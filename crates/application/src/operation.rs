use crate::{
    Application, ApplicationError, HostProcessContext, OwnerProcessProbe, probe_owner_process,
};
use anyhow::{Result, bail};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    fmt,
    path::Path,
    time::{Duration, Instant},
};
use winbranch_orchestrator::NativeOrchestrator;
use winbranch_state::{OperationRecord, OperationStatus as StateOperationStatus, StateStore};

const MAX_OPERATION_EVENT_PAGE_SIZE: u32 = 1_000;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum OperationStatus {
    Pending,
    Running,
    CancelRequested,
    Succeeded,
    Failed,
    Interrupted,
}

impl OperationStatus {
    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Succeeded | Self::Failed | Self::Interrupted)
    }

    pub fn is_active(self) -> bool {
        matches!(self, Self::Running | Self::CancelRequested)
    }
}

impl fmt::Display for OperationStatus {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Pending => "PENDING",
            Self::Running => "RUNNING",
            Self::CancelRequested => "CANCEL_REQUESTED",
            Self::Succeeded => "SUCCEEDED",
            Self::Failed => "FAILED",
            Self::Interrupted => "INTERRUPTED",
        })
    }
}

impl From<StateOperationStatus> for OperationStatus {
    fn from(value: StateOperationStatus) -> Self {
        match value {
            StateOperationStatus::Pending => Self::Pending,
            StateOperationStatus::Running => Self::Running,
            StateOperationStatus::CancelRequested => Self::CancelRequested,
            StateOperationStatus::Succeeded => Self::Succeeded,
            StateOperationStatus::Failed => Self::Failed,
            StateOperationStatus::Interrupted => Self::Interrupted,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OperationHandle {
    pub operation_id: String,
    pub cancellable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct OperationSnapshot {
    pub handle: OperationHandle,
    pub status: OperationStatus,
    pub checkpoint: String,
    pub stage: Value,
    pub safe_state: String,
    pub terminal_result: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProgressEvent {
    pub operation_id: String,
    pub sequence: u32,
    pub checkpoint: String,
    pub stage: Value,
    pub payload: Value,
    pub emitted_at: DateTime<Utc>,
}

impl Application {
    pub fn operation_snapshot(
        &self,
        operation_id: &str,
    ) -> std::result::Result<OperationSnapshot, Box<ApplicationError>> {
        self.operation_snapshot_inner(operation_id)
            .map_err(|error| {
                Box::new(ApplicationError::from_anyhow(
                    error,
                    Some(operation_id.to_owned()),
                    None,
                ))
            })
    }

    pub fn operation_events(
        &self,
        operation_id: &str,
        after_sequence: u32,
        limit: u32,
    ) -> std::result::Result<Vec<ProgressEvent>, Box<ApplicationError>> {
        self.operation_events_inner(operation_id, after_sequence, limit)
            .map_err(|error| {
                Box::new(ApplicationError::from_anyhow(
                    error,
                    Some(operation_id.to_owned()),
                    None,
                ))
            })
    }

    pub fn request_operation_cancel(
        &self,
        operation_id: &str,
    ) -> std::result::Result<OperationSnapshot, Box<ApplicationError>> {
        self.request_operation_cancel_inner(operation_id)
            .map_err(|error| {
                Box::new(ApplicationError::from_anyhow(
                    error,
                    Some(operation_id.to_owned()),
                    None,
                ))
            })
    }

    fn operation_snapshot_inner(&self, operation_id: &str) -> Result<OperationSnapshot> {
        let store = StateStore::open(&self.runtime().state_path)?;
        let operation = operation(&store, operation_id)?;
        operation_snapshot(&store, operation)
    }

    fn operation_events_inner(
        &self,
        operation_id: &str,
        after_sequence: u32,
        limit: u32,
    ) -> Result<Vec<ProgressEvent>> {
        if limit == 0 || limit > MAX_OPERATION_EVENT_PAGE_SIZE {
            bail!(
                "OPERATION_EVENT_PAGE_INVALID: limit must be between 1 and {MAX_OPERATION_EVENT_PAGE_SIZE}"
            );
        }
        let store = StateStore::open(&self.runtime().state_path)?;
        let current = operation(&store, operation_id)?;
        let status = OperationStatus::from(current.status);
        store
            .operation_events_after(operation_id, after_sequence, limit)?
            .into_iter()
            .map(|event| {
                let checkpoint = event.checkpoint;
                Ok(ProgressEvent {
                    operation_id: event.operation_id,
                    sequence: event.sequence,
                    stage: operation_stage_value(&checkpoint, &status.to_string()),
                    checkpoint,
                    payload: redact_operation_value(event.payload),
                    emitted_at: event.created_at,
                })
            })
            .collect()
    }

    fn request_operation_cancel_inner(&self, operation_id: &str) -> Result<OperationSnapshot> {
        let store = StateStore::open(&self.runtime().state_path)?;
        let host_context = (self.runtime().host_context_factory)()?;
        let updated = request_cancel(&store, operation_id, &host_context)?;
        operation_snapshot(&store, updated)
    }
}

pub fn operation_list_report(
    store: &StateStore,
    project: &str,
    branch: Option<&str>,
) -> Result<Value> {
    Ok(json!({
        "project": project,
        "branch": branch,
        "operations": operations_with_stage(store.operations(project, branch)?),
        "resource_locks": store.active_resource_locks(project)?,
    }))
}

pub fn operation_show_report(store: &StateStore, operation_id: &str) -> Result<Value> {
    let operation = operation(store, operation_id)?;
    Ok(json!({
        "stage": operation_stage_value(&operation.checkpoint, &operation.status.to_string()),
        "operation": operation,
        "resource_locks": store.operation_resource_locks(operation_id)?,
        "events": store.operation_events(operation_id)?,
        "receipt": store.operation_receipt(operation_id)?,
    }))
}

pub fn watch_operation(
    store: &StateStore,
    operation_id: &str,
    interval: Duration,
    timeout: Option<Duration>,
) -> Result<Value> {
    let started = Instant::now();
    loop {
        let operation = operation(store, operation_id)?;
        let terminal = matches!(
            operation.status,
            StateOperationStatus::Succeeded
                | StateOperationStatus::Failed
                | StateOperationStatus::Interrupted
        );
        let timed_out = timeout.is_some_and(|limit| started.elapsed() >= limit);
        if terminal || timed_out {
            return Ok(json!({
                "stage": operation_stage_value(
                    &operation.checkpoint,
                    &operation.status.to_string()
                ),
                "operation": operation,
                "resource_locks": store.operation_resource_locks(operation_id)?,
                "timed_out": timed_out,
            }));
        }
        std::thread::sleep(interval);
    }
}

pub fn cancel_operation(
    store: &StateStore,
    operation_id: &str,
    host_context: &HostProcessContext,
) -> Result<Value> {
    request_cancel(store, operation_id, host_context)?;
    Ok(json!({
        "operation": store.operation(operation_id)?,
        "resource_locks": store.operation_resource_locks(operation_id)?,
        "message": "cancellation requested; the owner will stop at the next persisted safe checkpoint",
    }))
}

fn request_cancel(
    store: &StateStore,
    operation_id: &str,
    host_context: &HostProcessContext,
) -> Result<OperationRecord> {
    let current = operation(store, operation_id)?;
    ensure_operation_owner_context(&current, host_context)?;
    store.request_operation_cancel(operation_id)?;
    operation(store, operation_id)
}

pub fn recover_operation(
    store: &StateStore,
    operation_id: &str,
    host_context: &HostProcessContext,
    stale_after: Duration,
) -> Result<Value> {
    let operation = operation(store, operation_id)?;
    ensure_operation_owner_context(&operation, host_context)?;
    if !matches!(
        operation.status,
        StateOperationStatus::Running | StateOperationStatus::CancelRequested
    ) {
        bail!(
            "operation {operation_id:?} is already terminal with status {}",
            operation.status
        );
    }
    let stale_after = chrono::Duration::from_std(stale_after)?;
    let heartbeat_age = Utc::now().signed_duration_since(operation.heartbeat_at);
    if heartbeat_age < stale_after {
        bail!(
            "BUSY: operation {operation_id} heartbeat is only {} seconds old; recovery requires at least {} seconds",
            heartbeat_age.num_seconds().max(0),
            stale_after.num_seconds()
        );
    }
    let owner_pid = operation.owner_pid.ok_or_else(|| {
        anyhow::anyhow!("operation has no owner PID; automatic recovery is unsafe")
    })?;
    let owner_started_at = operation.owner_process_started_at.ok_or_else(|| {
        anyhow::anyhow!(
            "operation has no owner process creation time; preserve the DB for legacy recovery"
        )
    })?;
    let process_probe = probe_owner_process(owner_pid)?;
    match &process_probe {
        OwnerProcessProbe::Alive { process_started_at }
            if *process_started_at == owner_started_at =>
        {
            bail!(
                "BUSY: owner PID {owner_pid} is still the same live process (created {owner_started_at})"
            )
        }
        OwnerProcessProbe::Inaccessible { os_error } => bail!(
            "OWNER_PROCESS_INACCESSIBLE: cannot verify PID {owner_pid} (Windows error {os_error}); retry from the owner's integrity level"
        ),
        OwnerProcessProbe::Alive { .. } | OwnerProcessProbe::NotRunning => {}
    }

    let previous_locks = store.operation_resource_locks(operation_id)?;
    let next_actions = json!([
        format!("winbranch operation show {operation_id}"),
        format!("winbranch status --project {} --json", operation.project_id),
        "retry only after checking lifecycle and live VM state"
    ]);
    store.interrupt_operation(
        operation_id,
        "stale owner was verified as exited or its PID was safely identified as reused",
        "CHECK_STATUS_BEFORE_RETRY",
        &next_actions,
    )?;
    Ok(json!({
        "operation": store.operation(operation_id)?,
        "released_resource_locks": previous_locks,
        "owner_process_probe": process_probe,
        "heartbeat_age_seconds": heartbeat_age.num_seconds().max(0),
        "next_actions": next_actions,
    }))
}

pub fn resume_operation(
    orchestrator: &NativeOrchestrator,
    store: &StateStore,
    operation_id: &str,
    host_context: &HostProcessContext,
) -> Result<Value> {
    let source = operation(store, operation_id)?;
    ensure_operation_owner_context(&source, host_context)?;
    if !matches!(
        source.status,
        StateOperationStatus::Failed | StateOperationStatus::Interrupted
    ) {
        bail!(
            "operation {operation_id:?} cannot be resumed from status {}",
            source.status
        );
    }

    let result = if matches!(source.operation.as_str(), "branch.create" | "branch.resume") {
        let branch_id = source
            .branch_id
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("source operation has no persisted branch target"))?;
        serde_json::to_value(orchestrator.resume_branch(&source.project_id, branch_id)?)?
    } else if matches!(source.operation.as_str(), "base.create" | "base.resume") {
        if let Some(spec_path) = source.request.get("spec").and_then(Value::as_str) {
            serde_json::to_value(orchestrator.resume_base(Path::new(spec_path))?)?
        } else {
            let base_id = source
                .request
                .get("base_id")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow::anyhow!("source operation has no persisted base target"))?;
            serde_json::to_value(orchestrator.resume_base_by_id(
                &source.project_id,
                base_id,
                None,
            )?)?
        }
    } else if matches!(
        source.operation.as_str(),
        "snapshot.create"
            | "snapshot.checkout"
            | "snapshot.verify"
            | "snapshot.reconcile"
            | "snapshot.delete"
            | "branch.clone.snapshot"
            | "snapshot.backup.create"
            | "snapshot.backup.verify"
    ) {
        orchestrator.resume_snapshot_operation(operation_id)?
    } else {
        bail!(
            "OPERATION_RESUME_UNSUPPORTED: operation={} supported=base.create|base.resume|branch.create|branch.resume|snapshot.create|snapshot.checkout|snapshot.verify|snapshot.reconcile|snapshot.delete|branch.clone.snapshot|snapshot.backup.create|snapshot.backup.verify alternatives=operation-show|snapshot-test-recover|repeat-dry-run",
            source.operation,
        );
    };
    Ok(json!({
        "resumed_from_operation_id": operation_id,
        "source_checkpoint": source.checkpoint,
        "result": result,
    }))
}

pub fn operation_stage_value(checkpoint: &str, status: &str) -> Value {
    let normalized = checkpoint.to_ascii_lowercase();
    let (name, expected_next) = if matches!(status, "SUCCEEDED" | "FAILED" | "INTERRUPTED") {
        ("Terminal", "inspect receipt or next_actions")
    } else if normalized == "accepted" {
        ("Accepted", "preflight")
    } else if normalized.contains("preflight") || normalized.contains("started") {
        ("Preflight", "plan verification or first side effect")
    } else if normalized.contains("plan") || normalized.contains("intent") {
        ("Plan verified", "requested side effect")
    } else if normalized.contains("guest")
        || normalized.contains("agent")
        || normalized.contains("verify")
    {
        ("Guest verification", "durable evidence commit")
    } else if normalized.contains("vbox")
        || normalized.contains("requested")
        || normalized.contains("clone")
        || normalized.contains("checkout")
    {
        (
            "Applying owned resource change",
            "observe and bind durable evidence",
        )
    } else if normalized.contains("commit") || normalized.contains("db_") {
        ("Committing durable state", "receipt")
    } else if normalized.contains("cleanup")
        || normalized.contains("destroy")
        || normalized.contains("delete")
    {
        ("Cleanup", "verify preserved evidence and receipt")
    } else {
        ("In progress", "next persisted checkpoint")
    };
    json!({
        "name": name,
        "checkpoint": checkpoint,
        "expected_next": expected_next,
    })
}

fn operation_snapshot(store: &StateStore, operation: OperationRecord) -> Result<OperationSnapshot> {
    let status = OperationStatus::from(operation.status);
    let receipt = status
        .is_terminal()
        .then(|| store.operation_receipt(&operation.operation_id))
        .transpose()?
        .flatten();
    let terminal_result = status.is_terminal().then(|| {
        let receipt_reference = receipt.map(|receipt| {
            json!({
                "receipt_id": receipt.receipt_id,
                "payload_sha256": receipt.payload_sha256,
            })
        });
        redact_operation_value(json!({
            "response": operation.response,
            "error_code": operation.error_code,
            "error_message": operation.error_message,
            "retryable": operation.retryable,
            "next_actions": structured_next_actions(operation.error_code.as_deref()),
            "receipt": receipt_reference,
        }))
    });
    Ok(OperationSnapshot {
        handle: OperationHandle {
            operation_id: operation.operation_id,
            cancellable: operation.cancellable,
        },
        checkpoint: operation.checkpoint.clone(),
        stage: operation_stage_value(&operation.checkpoint, &status.to_string()),
        status,
        safe_state: operation.safe_state,
        terminal_result,
    })
}

fn structured_next_actions(error_code: Option<&str>) -> Value {
    let action_code = match error_code {
        Some("IDEMPOTENCY_CONFLICT") => "USE_NEW_IDEMPOTENCY_KEY",
        Some(code) if code.contains("PLAN") => "REQUEST_FRESH_PLAN",
        Some(code) if code.contains("RECOVER") || code.contains("INTERRUPTED") => {
            "INSPECT_OPERATION_RECOVERY"
        }
        Some(_) => "INSPECT_OPERATION",
        None => "NONE",
    };
    if action_code == "NONE" {
        Value::Array(Vec::new())
    } else {
        json!([{"action_code": action_code, "parameters": {}}])
    }
}

fn redact_operation_value(value: Value) -> Value {
    match value {
        Value::Object(object) => Value::Object(
            object
                .into_iter()
                .map(|(key, value)| {
                    let normalized = key.to_ascii_lowercase();
                    let sensitive = matches!(normalized.as_str(), "password" | "secret" | "token")
                        || normalized.ends_with("_password")
                        || normalized.ends_with("_secret");
                    (
                        key,
                        if sensitive {
                            Value::String("[REDACTED]".to_owned())
                        } else {
                            redact_operation_value(value)
                        },
                    )
                })
                .collect(),
        ),
        Value::Array(values) => {
            Value::Array(values.into_iter().map(redact_operation_value).collect())
        }
        scalar => scalar,
    }
}

fn operation(store: &StateStore, operation_id: &str) -> Result<OperationRecord> {
    store.operation(operation_id)?.ok_or_else(|| {
        anyhow::anyhow!("RESOURCE_NOT_FOUND: operation {operation_id:?} does not exist")
    })
}

fn operations_with_stage(operations: Vec<OperationRecord>) -> Vec<Value> {
    operations
        .into_iter()
        .map(|operation| {
            let stage = operation_stage_value(&operation.checkpoint, &operation.status.to_string());
            let mut value = serde_json::to_value(operation).expect("operation must serialize");
            if let Some(object) = value.as_object_mut() {
                object.insert("stage".to_owned(), stage);
            }
            value
        })
        .collect()
}

fn ensure_operation_owner_context(
    operation: &OperationRecord,
    host_context: &HostProcessContext,
) -> Result<()> {
    let owner_sid = operation.owner_user_sid.as_deref().ok_or_else(|| {
        anyhow::anyhow!("operation has no owner Windows SID; preserve the DB for legacy recovery")
    })?;
    if !owner_sid.eq_ignore_ascii_case(&host_context.user_sid) {
        bail!(
            "EXECUTION_CONTEXT_MISMATCH: operation is owned by Windows SID {owner_sid}; current SID is {}",
            host_context.user_sid
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ApplicationRuntime, HypervisorProviderRegistration};
    use winbranch_hypervisor::HypervisorBackend;
    use winbranch_state::NewOperation;

    fn unavailable_backend() -> Result<Box<dyn HypervisorBackend>> {
        bail!("operation port must not initialize the hypervisor backend")
    }

    fn validate_fake_host_context(_context: &HostProcessContext) -> Result<()> {
        Ok(())
    }

    fn test_provider() -> HypervisorProviderRegistration {
        HypervisorProviderRegistration::new(
            "test",
            "test-control",
            "TEST_ONLY",
            unavailable_backend,
            validate_fake_host_context,
        )
    }

    fn fake_host_context() -> Result<HostProcessContext> {
        Ok(HostProcessContext {
            username: "test-user".to_owned(),
            user_sid: "S-1-5-21-test".to_owned(),
            integrity_level: "medium".to_owned(),
            integrity_rid: 0x2000,
            elevated: false,
            process_started_at: 1,
        })
    }

    #[test]
    fn operation_event_port_pages_by_sequence_and_redacts_once() {
        let directory = tempfile::tempdir().unwrap();
        let state_path = directory.path().join("state.db");
        let store = StateStore::open(&state_path).unwrap();
        let request = json!({});
        let operation = store
            .begin_operation(
                NewOperation {
                    project_id: "lab",
                    branch_id: Some("branch"),
                    operation: "branch.start",
                    request: &request,
                    previous_lifecycle: Some("READY"),
                    checkpoint: "accepted",
                    owner_pid: std::process::id(),
                    owner_process_started_at: Some(1),
                    owner_user_sid: Some("S-1-5-21-test"),
                    safe_state: "NO_SIDE_EFFECTS_STARTED",
                    cancellable: true,
                },
                &["project/lab/branch/branch".to_owned()],
            )
            .unwrap();
        store
            .append_operation_event(
                &operation.operation_id,
                "TEST",
                "first",
                &json!({"password":"canary-password","token_sha256":"safe-hash"}),
                None,
                Some("first"),
            )
            .unwrap();
        store
            .append_operation_event(
                &operation.operation_id,
                "TEST",
                "second",
                &json!({"nested":{"guest_secret":"canary-secret"}}),
                None,
                Some("second"),
            )
            .unwrap();

        let application = Application::new(ApplicationRuntime {
            workspace: directory.path().to_path_buf(),
            state_path,
            hypervisor_provider: test_provider(),
            host_context_factory: fake_host_context,
        });
        let first_page = application
            .operation_events(&operation.operation_id, 0, 1)
            .unwrap();
        assert_eq!(first_page.len(), 1);
        assert_eq!(first_page[0].sequence, 1);
        assert_eq!(first_page[0].payload["password"], "[REDACTED]");
        assert_eq!(first_page[0].payload["token_sha256"], "safe-hash");

        let second_page = application
            .operation_events(&operation.operation_id, first_page[0].sequence, 1)
            .unwrap();
        assert_eq!(second_page.len(), 1);
        assert_eq!(second_page[0].sequence, 2);
        assert_eq!(
            second_page[0].payload["nested"]["guest_secret"],
            "[REDACTED]"
        );
        assert!(
            application
                .operation_events(&operation.operation_id, second_page[0].sequence, 1)
                .unwrap()
                .is_empty()
        );
    }
}
