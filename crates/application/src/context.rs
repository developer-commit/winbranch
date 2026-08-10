use crate::{Command, HostProcessContext};
use anyhow::Result;
use std::path::PathBuf;
use winbranch_hypervisor::HypervisorBackend;

pub type BackendFactory = fn() -> Result<Box<dyn HypervisorBackend>>;
pub type HostContextFactory = fn() -> Result<HostProcessContext>;
pub type HostContextValidator = fn(&HostProcessContext) -> Result<()>;

/// Composition metadata for one hypervisor adapter.
///
/// The application deliberately knows only this registration. Concrete
/// adapters remain server dependencies, while each provider owns its process
/// security requirements and durable execution-context namespace.
#[derive(Clone, Copy)]
pub struct HypervisorProviderRegistration {
    provider_id: &'static str,
    execution_scope: &'static str,
    control_policy: &'static str,
    backend_factory: BackendFactory,
    host_context_validator: HostContextValidator,
}

impl HypervisorProviderRegistration {
    pub const fn new(
        provider_id: &'static str,
        execution_scope: &'static str,
        control_policy: &'static str,
        backend_factory: BackendFactory,
        host_context_validator: HostContextValidator,
    ) -> Self {
        Self {
            provider_id,
            execution_scope,
            control_policy,
            backend_factory,
            host_context_validator,
        }
    }

    pub fn provider_id(self) -> &'static str {
        self.provider_id
    }

    pub fn execution_scope(self) -> &'static str {
        self.execution_scope
    }

    pub fn control_policy(self) -> &'static str {
        self.control_policy
    }

    pub fn backend_factory(self) -> BackendFactory {
        self.backend_factory
    }

    pub fn connect(self) -> Result<Box<dyn HypervisorBackend>> {
        (self.backend_factory)()
    }

    pub fn validate_host_context(self, context: &HostProcessContext) -> Result<()> {
        (self.host_context_validator)(context)
    }
}

#[derive(Debug)]
pub struct ExecutionRequest {
    pub command: Command,
    pub requested_project: Option<String>,
    pub explicit: bool,
    pub host_memory_reserve_mb: Option<u64>,
    pub secret_disclosure: SecretDisclosureAuthorization,
    pub credential_password: Option<String>,
    pub plan_authorization: Option<PlanAuthorization>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanAuthorization {
    pub plan_hash: String,
    pub scope: String,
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
    pub hypervisor_provider: HypervisorProviderRegistration,
    pub host_context_factory: HostContextFactory,
}

impl ApplicationRuntime {
    pub fn bind_hypervisor_provider(&self) -> Result<()> {
        winbranch_state::StateStore::open(&self.state_path)?
            .claim_hypervisor_provider(self.hypervisor_provider.provider_id())?;
        Ok(())
    }
}
