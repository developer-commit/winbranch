use crate::{Command, HostProcessContext};
use anyhow::Result;
use std::path::PathBuf;
use winbranch_hypervisor::HypervisorBackend;

pub type BackendFactory = fn() -> Result<Box<dyn HypervisorBackend>>;
pub type HostContextFactory = fn() -> Result<HostProcessContext>;

#[derive(Debug)]
pub struct ExecutionRequest {
    pub command: Command,
    pub requested_project: Option<String>,
    pub explicit: bool,
    pub host_memory_reserve_mb: Option<u64>,
    pub secret_disclosure: SecretDisclosureAuthorization,
    pub credential_password: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretDisclosureAuthorization {
    Denied,
    Authorized,
}

impl SecretDisclosureAuthorization {
    pub fn is_authorized(self) -> bool {
        matches!(self, Self::Authorized)
    }
}

#[derive(Clone)]
pub struct ApplicationRuntime {
    pub workspace: PathBuf,
    pub state_path: PathBuf,
    pub backend_factory: BackendFactory,
    pub host_context_factory: HostContextFactory,
}
