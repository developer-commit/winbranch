use crate::NativeOrchestrator;
use anyhow::{Result, anyhow, bail};
use std::path::{Path, PathBuf};
use winbranch_hypervisor::HypervisorBackend;
use winbranch_state::StateStore;

impl NativeOrchestrator {
    pub fn new(
        store: StateStore,
        workspace: impl Into<PathBuf>,
        backend_factory: fn() -> Result<Box<dyn HypervisorBackend>>,
    ) -> Self {
        Self {
            store,
            workspace: workspace.into(),
            backend_factory,
            host_memory_reserve_mb: None,
            active_operation_id: Default::default(),
        }
    }

    pub fn with_host_memory_reserve(mut self, reserve_mb: Option<u64>) -> Self {
        self.host_memory_reserve_mb = reserve_mb;
        self
    }

    pub(crate) fn store(&self) -> &StateStore {
        &self.store
    }

    pub(crate) fn workspace(&self) -> &Path {
        &self.workspace
    }

    pub fn set_active_operation(&self, operation_id: Option<String>) {
        *self.active_operation_id.borrow_mut() = operation_id;
    }

    pub(crate) fn active_operation_id(&self) -> Result<String> {
        self.active_operation_id
            .borrow()
            .clone()
            .ok_or_else(|| anyhow!("snapshot mutation requires a tracked operation"))
    }

    pub(crate) fn connect_backend(&self) -> Result<Box<dyn HypervisorBackend>> {
        (self.backend_factory)()
    }

    pub(crate) fn operation_checkpoint(&self, checkpoint: &str) -> Result<()> {
        let Some(operation_id) = self.active_operation_id.borrow().clone() else {
            return Ok(());
        };
        self.store
            .heartbeat_operation(&operation_id, Some(checkpoint))?;
        if self.store.operation_cancel_requested(&operation_id)? {
            bail!(
                "OPERATION_CANCELLED: operation {operation_id} stopped at safe checkpoint {checkpoint}"
            );
        }
        Ok(())
    }
}
