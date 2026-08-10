use crate::*;
use anyhow::{Context, Result};
use serde::Serialize;
use winbranch_orchestrator::NativeOrchestrator;
use winbranch_state::{NewOperation, OperationAdmission as StateOperationAdmission, StateStore};

#[derive(Debug, Clone)]
pub struct OperationStarted {
    pub handle: OperationHandle,
}

pub trait ExecutionObserver {
    fn execution_context(
        &mut self,
        _target: &TargetSelection,
        _read_semantics: ReadSemantics,
    ) -> Result<()> {
        Ok(())
    }

    fn operation_started(&mut self, _event: &OperationStarted) -> Result<()> {
        Ok(())
    }

    fn command_finished(&mut self) -> Result<()> {
        Ok(())
    }

    fn operation_finished(&mut self) -> Result<()> {
        Ok(())
    }
}

#[derive(Default)]
pub struct NoopExecutionObserver;

impl ExecutionObserver for NoopExecutionObserver {}

#[derive(Clone)]
pub struct Application {
    runtime: ApplicationRuntime,
}

impl Application {
    pub fn new(runtime: ApplicationRuntime) -> Self {
        Self { runtime }
    }

    pub fn runtime(&self) -> &ApplicationRuntime {
        &self.runtime
    }

    pub fn execute(
        &self,
        request: ExecutionRequest,
        observer: &mut dyn ExecutionObserver,
    ) -> std::result::Result<CommandOutcome, Box<ApplicationError>> {
        let initial_target =
            syntactic_target_selection(&request.command, request.requested_project.as_deref());
        let mut observer = CapturingObserver {
            inner: observer,
            target: Some(initial_target),
            operation_id: None,
        };
        self.execute_inner(request, None, &mut observer)
            .map_err(|error| {
                Box::new(ApplicationError::from_anyhow(
                    error,
                    observer.operation_id,
                    observer.target,
                ))
            })
    }

    pub(crate) fn execute_idempotent(
        &self,
        request: ExecutionRequest,
        idempotency_key: &str,
        request_sha256: &str,
        observer: &mut dyn ExecutionObserver,
    ) -> std::result::Result<CommandOutcome, Box<ApplicationError>> {
        let initial_target =
            syntactic_target_selection(&request.command, request.requested_project.as_deref());
        let mut observer = CapturingObserver {
            inner: observer,
            target: Some(initial_target),
            operation_id: None,
        };
        self.execute_inner(
            request,
            Some(IdempotencyContext {
                key: idempotency_key,
                request_sha256,
            }),
            &mut observer,
        )
        .map_err(|error| {
            Box::new(ApplicationError::from_anyhow(
                error,
                observer.operation_id,
                observer.target,
            ))
        })
    }

    fn execute_inner(
        &self,
        request: ExecutionRequest,
        idempotency: Option<IdempotencyContext<'_>>,
        observer: &mut dyn ExecutionObserver,
    ) -> Result<CommandOutcome> {
        let ExecutionRequest {
            command,
            requested_project,
            explicit,
            host_memory_reserve_mb,
            secret_disclosure,
            credential_password,
            plan_authorization,
        } = request;
        let read_semantics = ReadSemantics::from_policy(command_read_semantics(&command));

        validate_explicit_target(&command, requested_project.as_deref(), explicit)?;
        let host_context = (self.runtime.host_context_factory)()?;
        enforce_privilege_boundary(&command, &host_context, self.runtime.hypervisor_provider)?;

        if matches!(
            &command,
            Command::Privilege {
                command: PrivilegeCommand::Status
            }
        ) {
            let target = syntactic_target_selection(&command, requested_project.as_deref());
            observer.execution_context(&target, read_semantics)?;
            return Ok(CommandOutcome {
                payload: serde_json::to_value(PrivilegeStatusReport::new(
                    host_context,
                    self.runtime.hypervisor_provider,
                ))?,
                target: Some(target),
                read_semantics,
                operation_id: None,
                presentation: PresentationHint::Generic,
            });
        }

        let store = StateStore::open(&self.runtime.state_path).with_context(|| {
            format!(
                "failed to open state database {}",
                self.runtime.state_path.display()
            )
        })?;
        if let Some(idempotency) = idempotency
            && let Some(operation) =
                store.operation_for_idempotency(idempotency.key, idempotency.request_sha256)?
        {
            let target = TargetSelection {
                project_id: (operation.project_id != "__global__")
                    .then_some(operation.project_id.clone()),
                project_source: "operation-replay",
                branch_id: operation.branch_id.clone(),
                branch_source: operation.branch_id.as_ref().map(|_| "operation-replay"),
            };
            observer.execution_context(&target, read_semantics)?;
            observer.operation_started(&OperationStarted {
                handle: OperationHandle {
                    operation_id: operation.operation_id.clone(),
                    cancellable: operation.cancellable,
                },
            })?;
            observer.operation_finished()?;
            return Ok(CommandOutcome {
                payload: serde_json::json!({
                    "operation_id": operation.operation_id,
                    "replayed": true,
                }),
                target: Some(target),
                read_semantics,
                operation_id: Some(operation.operation_id),
                presentation: PresentationHint::Generic,
            });
        }
        if let Some(authorization) = plan_authorization {
            store.validate_api_plan(&authorization.plan_hash, &authorization.scope)?;
        }
        let selected_project = if command_requires_project(&command) {
            Some(resolve_project(
                &store,
                requested_project.as_deref(),
                explicit,
            )?)
        } else {
            None
        };
        let mut resolved_target = resolve_target_selection(
            &command,
            requested_project.as_deref(),
            explicit,
            &store,
            selected_project.as_deref(),
        )?;
        observer.execution_context(&resolved_target, read_semantics)?;

        match privilege_requirement(&command) {
            PrivilegeRequirement::HypervisorControl => {
                store.claim_hypervisor_provider(self.runtime.hypervisor_provider.provider_id())?;
                if read_semantics == ReadSemantics::LiveProbeNoPersist {
                    store.validate_host_execution_context(
                        self.runtime.hypervisor_provider.execution_scope(),
                        &host_context.user_sid,
                        &host_context.integrity_level,
                        host_context.elevated,
                    )?;
                } else {
                    store.claim_host_execution_context(
                        self.runtime.hypervisor_provider.execution_scope(),
                        &host_context.user_sid,
                        &host_context.username,
                        &host_context.integrity_level,
                        host_context.elevated,
                    )?;
                }
            }
            PrivilegeRequirement::Any => {}
        }

        let orchestrator_store = StateStore::open(&self.runtime.state_path).with_context(|| {
            format!(
                "failed to open orchestrator state database {}",
                self.runtime.state_path.display()
            )
        })?;
        let orchestrator = NativeOrchestrator::new(
            orchestrator_store,
            &self.runtime.workspace,
            self.runtime.hypervisor_provider.backend_factory(),
        )
        .with_host_memory_reserve(host_memory_reserve_mb);
        let project = selected_project.as_deref().unwrap_or_default();
        let tracked_spec = tracked_operation_spec(&command, project, &store, &orchestrator)?;
        if idempotency.is_some() && tracked_spec.is_none() {
            anyhow::bail!(
                "SUBMISSION_NOT_DURABLE: this request is a query and cannot be admitted as a mutation"
            );
        }
        let mut replayed_operation = None;
        let operation_session = tracked_spec
            .as_ref()
            .map(|spec| {
                let operation = NewOperation {
                    project_id: &spec.project_id,
                    branch_id: spec.branch_id.as_deref(),
                    operation: spec.operation,
                    request: &spec.request,
                    previous_lifecycle: spec.previous_lifecycle.as_deref(),
                    checkpoint: "accepted",
                    owner_pid: std::process::id(),
                    owner_process_started_at: Some(host_context.process_started_at),
                    owner_user_sid: Some(&host_context.user_sid),
                    safe_state: "NO_SIDE_EFFECTS_STARTED",
                    cancellable: spec.cancellable,
                };
                if let Some(idempotency) = idempotency {
                    match store.begin_idempotent_operation_session(
                        operation,
                        &spec.resource_keys,
                        idempotency.key,
                        idempotency.request_sha256,
                    )? {
                        StateOperationAdmission::Started(session) => Ok(Some(session)),
                        StateOperationAdmission::Replayed(operation) => {
                            replayed_operation = Some(operation);
                            Ok(None)
                        }
                    }
                } else {
                    store
                        .begin_operation_session(operation, &spec.resource_keys)
                        .map(Some)
                }
            })
            .transpose()?
            .flatten();
        if let Some(operation) = replayed_operation {
            let handle = OperationHandle {
                operation_id: operation.operation_id.clone(),
                cancellable: operation.cancellable,
            };
            observer.operation_started(&OperationStarted {
                handle: handle.clone(),
            })?;
            observer.operation_finished()?;
            return Ok(CommandOutcome {
                payload: serde_json::json!({
                    "operation_id": handle.operation_id,
                    "replayed": true,
                }),
                target: Some(resolved_target),
                read_semantics,
                operation_id: Some(operation.operation_id),
                presentation: PresentationHint::Generic,
            });
        }
        let operation_id = operation_session
            .as_ref()
            .map(|session| session.record().operation_id.clone());

        if let Some(session) = &operation_session {
            orchestrator.set_active_operation(operation_id.clone());
            if let Some(branch_id) = session.record().branch_id.as_ref()
                && resolved_target.branch_id.is_none()
            {
                resolved_target.branch_id = Some(branch_id.clone());
                resolved_target.branch_source = Some("resolved-resource");
            }
            observer.execution_context(&resolved_target, read_semantics)?;
            if let Err(error) = observer.operation_started(&OperationStarted {
                handle: OperationHandle {
                    operation_id: session.record().operation_id.clone(),
                    cancellable: session.record().cancellable,
                },
            }) {
                orchestrator.set_active_operation(None);
                let _ = observer.operation_finished();
                return Err(error);
            }
        }

        let dispatch_result = dispatch_command(
            &orchestrator,
            &store,
            &self.runtime.workspace,
            &self.runtime.state_path,
            project,
            &resolved_target,
            &host_context,
            self.runtime.hypervisor_provider,
            secret_disclosure,
            credential_password,
            command,
        );
        observer.command_finished()?;
        orchestrator.set_active_operation(None);

        let final_result = match (operation_session, dispatch_result) {
            (Some(session), Ok(output)) => {
                let terminal_result = serde_json::json!({
                    "kind": "operation_receipt",
                    "operation_id": session.record().operation_id,
                });
                session.succeed(Some(&terminal_result))?;
                Ok(output)
            }
            (Some(session), Err(error)) => {
                let message = format!("{error:#}");
                let error_code = operation_error_code(&message);
                let operation_id = session.record().operation_id.clone();
                let next_actions = operation_failure_next_actions(
                    &error_code,
                    &message,
                    &operation_id,
                    &session.record().project_id,
                    session.record().branch_id.as_deref(),
                );
                if error_code == "OPERATION_CANCELLED" {
                    session.interrupt(
                        &message,
                        "STOPPED_AT_PERSISTED_CHECKPOINT",
                        &next_actions,
                    )?;
                } else {
                    session.fail(
                        &error_code,
                        &message,
                        operation_error_is_retryable(&error_code),
                        operation_failure_safe_state(&error_code),
                        &next_actions,
                    )?;
                }
                Err(error)
            }
            (None, result) => result,
        };
        observer.operation_finished()?;

        let output = final_result?;
        let target = output
            .target_override
            .or_else(|| Some(resolved_target.clone()));
        Ok(CommandOutcome {
            payload: output.payload,
            target,
            read_semantics,
            operation_id,
            presentation: output.presentation,
        })
    }
}

#[derive(Clone, Copy)]
struct IdempotencyContext<'a> {
    key: &'a str,
    request_sha256: &'a str,
}

struct CapturingObserver<'a> {
    inner: &'a mut dyn ExecutionObserver,
    target: Option<TargetSelection>,
    operation_id: Option<String>,
}

impl ExecutionObserver for CapturingObserver<'_> {
    fn execution_context(
        &mut self,
        target: &TargetSelection,
        read_semantics: ReadSemantics,
    ) -> Result<()> {
        self.target = Some(target.clone());
        self.inner.execution_context(target, read_semantics)
    }

    fn operation_started(&mut self, event: &OperationStarted) -> Result<()> {
        self.operation_id = Some(event.handle.operation_id.clone());
        self.inner.operation_started(event)
    }

    fn command_finished(&mut self) -> Result<()> {
        self.inner.command_finished()
    }

    fn operation_finished(&mut self) -> Result<()> {
        self.inner.operation_finished()
    }
}

#[derive(Debug, Serialize)]
struct PrivilegeStatusReport {
    current: HostProcessContext,
    hypervisor_provider: &'static str,
    hypervisor_control: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    virtualbox_control: Option<&'static str>,
    external_debugger_connection: &'static str,
}

impl PrivilegeStatusReport {
    fn new(current: HostProcessContext, provider: HypervisorProviderRegistration) -> Self {
        Self {
            current,
            hypervisor_provider: provider.provider_id(),
            hypervisor_control: provider.control_policy(),
            virtualbox_control: (provider.provider_id() == "virtualbox")
                .then_some(provider.control_policy()),
            external_debugger_connection: "USER_MANAGED: use debug connection to print an elevated KD/WinDbg command; WinBranch never launches, inspects, or stops that process",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::bail;
    use serde_json::Value;
    use tempfile::tempdir;
    use winbranch_hypervisor::HypervisorBackend;

    fn unavailable_backend() -> Result<Box<dyn HypervisorBackend>> {
        bail!("backend must not be opened by a pure project-list read")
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

    #[derive(Default)]
    struct RecordingObserver {
        targets: Vec<TargetSelection>,
        operations_started: usize,
    }

    impl ExecutionObserver for RecordingObserver {
        fn execution_context(
            &mut self,
            target: &TargetSelection,
            _read_semantics: ReadSemantics,
        ) -> Result<()> {
            self.targets.push(target.clone());
            Ok(())
        }

        fn operation_started(&mut self, _event: &OperationStarted) -> Result<()> {
            self.operations_started += 1;
            Ok(())
        }
    }

    #[test]
    fn application_executes_pure_read_without_cli_or_backend() {
        let directory = tempdir().unwrap();
        let application = Application::new(ApplicationRuntime {
            workspace: directory.path().to_path_buf(),
            state_path: directory.path().join("state.db"),
            hypervisor_provider: test_provider(),
            host_context_factory: fake_host_context,
        });
        let mut observer = RecordingObserver::default();

        let outcome = application
            .execute(
                ExecutionRequest {
                    command: Command::Project {
                        command: ProjectCommand::List,
                    },
                    requested_project: None,
                    explicit: false,
                    host_memory_reserve_mb: None,
                    secret_disclosure: SecretDisclosureAuthorization::Denied,
                    credential_password: None,
                    plan_authorization: None,
                },
                &mut observer,
            )
            .unwrap();

        assert_eq!(
            outcome.payload.get("kind").and_then(Value::as_str),
            Some("project_catalog")
        );
        assert_eq!(outcome.read_semantics, ReadSemantics::PureStateRead);
        assert_eq!(outcome.operation_id, None);
        assert_eq!(outcome.presentation, PresentationHint::Generic);
        assert_eq!(observer.operations_started, 0);
        assert_eq!(observer.targets.len(), 1);
    }

    #[test]
    fn application_error_is_structured_before_transport_rendering() {
        let directory = tempdir().unwrap();
        let application = Application::new(ApplicationRuntime {
            workspace: directory.path().to_path_buf(),
            state_path: directory.path().join("state.db"),
            hypervisor_provider: test_provider(),
            host_context_factory: fake_host_context,
        });
        let mut observer = RecordingObserver::default();

        let error = application
            .execute(
                ExecutionRequest {
                    command: Command::Status { branch: None },
                    requested_project: None,
                    explicit: true,
                    host_memory_reserve_mb: None,
                    secret_disclosure: SecretDisclosureAuthorization::Denied,
                    credential_password: None,
                    plan_authorization: None,
                },
                &mut observer,
            )
            .unwrap_err();

        assert_eq!(error.code, "USAGE_ERROR");
        assert_eq!(error.category, "usage");
        assert!(!error.retryable);
        assert_eq!(error.safe_state, "NO_SIDE_EFFECTS_STARTED");
        assert_eq!(error.operation_id, None);
        assert_eq!(
            error.target.as_ref().map(|target| target.project_source),
            Some("unresolved")
        );
    }
}
