use crate::{
    Application, ApplicationError, ApplicationRuntime, CommandOutcome, ExecutionObserver,
    ExecutionRequest, NoopExecutionObserver, OperationHandle, OperationStarted, OwnerProcessProbe,
    command_read_semantics, probe_owner_process,
};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc::{self, Receiver, SyncSender, TrySendError},
    },
    thread,
    time::{Duration, Instant},
};
use uuid::Uuid;
use winbranch_state::{DaemonLeaseRecord, StateStore};

#[derive(Debug, Clone)]
pub struct ControlExecutorConfig {
    pub queue_capacity: usize,
    pub admission_timeout: Duration,
    pub query_timeout: Duration,
    pub operation_deadline: Duration,
    pub drain_timeout: Duration,
}

impl Default for ControlExecutorConfig {
    fn default() -> Self {
        Self {
            queue_capacity: 64,
            admission_timeout: Duration::from_secs(10),
            query_timeout: Duration::from_secs(30),
            operation_deadline: Duration::from_secs(6 * 60 * 60),
            drain_timeout: Duration::from_secs(30),
        }
    }
}

#[derive(Debug)]
pub struct SubmissionRequest {
    pub execution: ExecutionRequest,
    pub normalized_request: Value,
}

#[derive(Debug)]
pub enum ControlPlaneError {
    Application(Box<ApplicationError>),
    QueueFull,
    Draining,
    WorkerUnavailable,
    AdmissionTimeout,
    QueryTimeout,
    InvalidQuery,
}

impl std::fmt::Display for ControlPlaneError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Application(error) => write!(formatter, "{error}"),
            Self::QueueFull => formatter.write_str("EXECUTOR_QUEUE_FULL: control queue is full"),
            Self::Draining => formatter.write_str("DAEMON_DRAINING: new work is not accepted"),
            Self::WorkerUnavailable => {
                formatter.write_str("EXECUTOR_UNAVAILABLE: control worker is not running")
            }
            Self::AdmissionTimeout => formatter.write_str(
                "EXECUTOR_ADMISSION_TIMEOUT: operation admission did not complete before the deadline",
            ),
            Self::QueryTimeout => formatter.write_str(
                "EXECUTOR_QUERY_TIMEOUT: live query did not complete before the deadline",
            ),
            Self::InvalidQuery => formatter.write_str(
                "QUERY_REQUIRED: mutations must use durable submission with an idempotency key",
            ),
        }
    }
}

impl std::error::Error for ControlPlaneError {}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ControlPlaneStatus {
    pub ready: bool,
    pub accepting: bool,
    pub worker_alive: bool,
    pub queue_capacity: usize,
    pub queued: usize,
    pub active_jobs: usize,
    pub active_operation_id: Option<String>,
    pub worker_epoch: String,
    pub operation_deadline_seconds: u64,
}

#[derive(Clone)]
pub struct ControlPlane {
    application: Application,
    sender: SyncSender<WorkerJob>,
    status: Arc<ExecutorStatus>,
    config: ControlExecutorConfig,
}

struct ExecutorStatus {
    admission_gate: Mutex<()>,
    accepting: AtomicBool,
    worker_alive: AtomicBool,
    shutdown_enqueued: AtomicBool,
    queued: AtomicUsize,
    active_jobs: AtomicUsize,
    active_operation_id: Mutex<Option<String>>,
    queue_capacity: usize,
    worker_epoch: String,
}

enum WorkerJob {
    Mutation {
        request: SubmissionRequest,
        idempotency_key: String,
        response: SyncSender<Result<OperationHandle, ControlPlaneError>>,
    },
    Query {
        request: ExecutionRequest,
        response: SyncSender<Result<CommandOutcome, ControlPlaneError>>,
    },
    PlanQuery {
        request: ExecutionRequest,
        scope: String,
        ttl: Duration,
        response: SyncSender<Result<CommandOutcome, ControlPlaneError>>,
    },
    Shutdown,
}

impl ControlPlane {
    pub fn start(runtime: ApplicationRuntime, config: ControlExecutorConfig) -> Self {
        let application = Application::new(runtime.clone());
        let (sender, receiver) = mpsc::sync_channel(config.queue_capacity.max(1));
        let status = Arc::new(ExecutorStatus {
            admission_gate: Mutex::new(()),
            accepting: AtomicBool::new(true),
            worker_alive: AtomicBool::new(true),
            shutdown_enqueued: AtomicBool::new(false),
            queued: AtomicUsize::new(0),
            active_jobs: AtomicUsize::new(0),
            active_operation_id: Mutex::new(None),
            queue_capacity: config.queue_capacity.max(1),
            worker_epoch: format!("worker-{}", Uuid::new_v4().simple()),
        });
        let worker_status = Arc::clone(&status);
        let operation_deadline = config.operation_deadline;
        thread::Builder::new()
            .name("winbranch-control".to_owned())
            .spawn(move || {
                run_worker(runtime, receiver, worker_status, operation_deadline);
            })
            .expect("failed to start the serialized control worker");
        Self {
            application,
            sender,
            status,
            config,
        }
    }

    pub fn submit(
        &self,
        request: SubmissionRequest,
        idempotency_key: &str,
    ) -> Result<OperationHandle, ControlPlaneError> {
        let admission = self
            .status
            .admission_gate
            .lock()
            .expect("admission gate mutex poisoned");
        if !self.status.accepting.load(Ordering::Acquire) {
            return Err(ControlPlaneError::Draining);
        }
        if !self.status.worker_alive.load(Ordering::Acquire) {
            return Err(ControlPlaneError::WorkerUnavailable);
        }
        let (response, result) = mpsc::sync_channel(1);
        self.enqueue(WorkerJob::Mutation {
            request,
            idempotency_key: idempotency_key.to_owned(),
            response,
        })?;
        drop(admission);
        result
            .recv_timeout(self.config.admission_timeout)
            .map_err(|_| ControlPlaneError::AdmissionTimeout)?
    }

    pub fn query(&self, request: ExecutionRequest) -> Result<CommandOutcome, ControlPlaneError> {
        let semantics = command_read_semantics(&request.command);
        if matches!(semantics, "mutation" | "refresh-and-persist") {
            return Err(ControlPlaneError::InvalidQuery);
        }
        if semantics == "pure-state-read" {
            return self
                .application
                .execute(request, &mut NoopExecutionObserver)
                .map_err(ControlPlaneError::Application);
        }
        let admission = self
            .status
            .admission_gate
            .lock()
            .expect("admission gate mutex poisoned");
        if !self.status.accepting.load(Ordering::Acquire) {
            return Err(ControlPlaneError::Draining);
        }
        let (response, result) = mpsc::sync_channel(1);
        self.enqueue(WorkerJob::Query { request, response })?;
        drop(admission);
        result
            .recv_timeout(self.config.query_timeout)
            .map_err(|_| ControlPlaneError::QueryTimeout)?
    }

    pub fn plan_query(
        &self,
        request: ExecutionRequest,
        scope: &str,
        ttl: Duration,
    ) -> Result<CommandOutcome, ControlPlaneError> {
        if matches!(
            command_read_semantics(&request.command),
            "mutation" | "refresh-and-persist"
        ) {
            return Err(ControlPlaneError::InvalidQuery);
        }
        let admission = self
            .status
            .admission_gate
            .lock()
            .expect("admission gate mutex poisoned");
        if !self.status.accepting.load(Ordering::Acquire) {
            return Err(ControlPlaneError::Draining);
        }
        if !self.status.worker_alive.load(Ordering::Acquire) {
            return Err(ControlPlaneError::WorkerUnavailable);
        }
        let (response, result) = mpsc::sync_channel(1);
        self.enqueue(WorkerJob::PlanQuery {
            request,
            scope: scope.to_owned(),
            ttl,
            response,
        })?;
        drop(admission);
        result
            .recv_timeout(self.config.query_timeout)
            .map_err(|_| ControlPlaneError::QueryTimeout)?
    }

    pub fn operation_snapshot(
        &self,
        operation_id: &str,
    ) -> Result<crate::OperationSnapshot, ControlPlaneError> {
        self.application
            .operation_snapshot(operation_id)
            .map_err(ControlPlaneError::Application)
    }

    pub fn state_query(
        &self,
        request: crate::StateQueryRequest,
    ) -> Result<crate::QueryOutcome, ControlPlaneError> {
        self.application
            .state_query(request)
            .map_err(ControlPlaneError::Application)
    }

    pub fn operation_events(
        &self,
        operation_id: &str,
        after_sequence: u32,
        limit: u32,
    ) -> Result<Vec<crate::ProgressEvent>, ControlPlaneError> {
        self.application
            .operation_events(operation_id, after_sequence, limit)
            .map_err(ControlPlaneError::Application)
    }

    pub fn request_cancel(
        &self,
        operation_id: &str,
    ) -> Result<crate::OperationSnapshot, ControlPlaneError> {
        self.application
            .request_operation_cancel(operation_id)
            .map_err(ControlPlaneError::Application)
    }

    pub fn status(&self) -> ControlPlaneStatus {
        let worker_alive = self.status.worker_alive.load(Ordering::Acquire);
        let accepting = self.status.accepting.load(Ordering::Acquire);
        ControlPlaneStatus {
            ready: worker_alive && accepting,
            accepting,
            worker_alive,
            queue_capacity: self.status.queue_capacity,
            queued: self.status.queued.load(Ordering::Acquire),
            active_jobs: self.status.active_jobs.load(Ordering::Acquire),
            active_operation_id: self
                .status
                .active_operation_id
                .lock()
                .expect("active operation mutex poisoned")
                .clone(),
            worker_epoch: self.status.worker_epoch.clone(),
            operation_deadline_seconds: self.config.operation_deadline.as_secs(),
        }
    }

    pub fn begin_drain(&self, timeout: Option<Duration>) -> bool {
        {
            let _admission = self
                .status
                .admission_gate
                .lock()
                .expect("admission gate mutex poisoned");
            self.status.accepting.store(false, Ordering::Release);
        }
        let deadline = Instant::now() + timeout.unwrap_or(self.config.drain_timeout);
        while Instant::now() < deadline {
            if self.status.queued.load(Ordering::Acquire) == 0
                && self.status.active_jobs.load(Ordering::Acquire) == 0
                && self
                    .status
                    .active_operation_id
                    .lock()
                    .expect("active operation mutex poisoned")
                    .is_none()
            {
                if !self.status.worker_alive.load(Ordering::Acquire) {
                    return true;
                }
                if self.status.shutdown_enqueued.swap(true, Ordering::AcqRel) {
                    return true;
                }
                match self.enqueue(WorkerJob::Shutdown) {
                    Ok(()) | Err(ControlPlaneError::WorkerUnavailable) => return true,
                    Err(ControlPlaneError::QueueFull) => {
                        self.status
                            .shutdown_enqueued
                            .store(false, Ordering::Release);
                    }
                    Err(_) => unreachable!("shutdown enqueue only reports queue state"),
                }
            }
            thread::sleep(Duration::from_millis(20));
        }
        false
    }

    fn enqueue(&self, job: WorkerJob) -> Result<(), ControlPlaneError> {
        self.status.queued.fetch_add(1, Ordering::AcqRel);
        match self.sender.try_send(job) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(_)) => {
                self.status.queued.fetch_sub(1, Ordering::AcqRel);
                Err(ControlPlaneError::QueueFull)
            }
            Err(TrySendError::Disconnected(_)) => {
                self.status.queued.fetch_sub(1, Ordering::AcqRel);
                self.status.worker_alive.store(false, Ordering::Release);
                Err(ControlPlaneError::WorkerUnavailable)
            }
        }
    }
}

fn run_worker(
    runtime: ApplicationRuntime,
    receiver: Receiver<WorkerJob>,
    status: Arc<ExecutorStatus>,
    operation_deadline: Duration,
) {
    let application = Application::new(runtime);
    while let Ok(job) = receiver.recv() {
        status.queued.fetch_sub(1, Ordering::AcqRel);
        if matches!(job, WorkerJob::Shutdown) {
            break;
        }
        status.active_jobs.fetch_add(1, Ordering::AcqRel);
        let completed = catch_unwind(AssertUnwindSafe(|| match job {
            WorkerJob::Mutation {
                request,
                idempotency_key,
                response,
            } => execute_mutation(
                &application,
                request,
                &idempotency_key,
                response,
                &status,
                operation_deadline,
            ),
            WorkerJob::Query { request, response } => {
                let result = application
                    .execute(request, &mut NoopExecutionObserver)
                    .map_err(ControlPlaneError::Application);
                let _ = response.send(result);
            }
            WorkerJob::PlanQuery {
                request,
                scope,
                ttl,
                response,
            } => {
                let result = execute_plan_query(&application, request, &scope, ttl);
                let _ = response.send(result);
            }
            WorkerJob::Shutdown => {}
        }));
        status.active_jobs.fetch_sub(1, Ordering::AcqRel);
        if completed.is_err() {
            status.worker_alive.store(false, Ordering::Release);
            status.accepting.store(false, Ordering::Release);
            break;
        }
    }
    status.worker_alive.store(false, Ordering::Release);
    status.accepting.store(false, Ordering::Release);
}

fn execute_plan_query(
    application: &Application,
    request: ExecutionRequest,
    scope: &str,
    ttl: Duration,
) -> Result<CommandOutcome, ControlPlaneError> {
    let mut outcome = application
        .execute(request, &mut NoopExecutionObserver)
        .map_err(ControlPlaneError::Application)?;
    let plan_hash = find_plan_hash(&outcome.payload).ok_or_else(|| {
        ControlPlaneError::Application(Box::new(ApplicationError::from_anyhow(
            anyhow::anyhow!("PLAN_CONTRACT_INVALID: plan response did not contain a plan hash"),
            None,
            outcome.target.clone(),
        )))
    })?;
    let store = StateStore::open(&application.runtime().state_path).map_err(|error| {
        ControlPlaneError::Application(Box::new(ApplicationError::from_anyhow(
            error.into(),
            None,
            outcome.target.clone(),
        )))
    })?;
    let expires_at = store
        .issue_api_plan(&plan_hash, scope, ttl.as_secs())
        .map_err(|error| {
            ControlPlaneError::Application(Box::new(ApplicationError::from_anyhow(
                error.into(),
                None,
                outcome.target.clone(),
            )))
        })?;
    let authorization = serde_json::json!({
        "plan_hash": plan_hash,
        "expires_at": expires_at.to_rfc3339(),
    });
    if let Some(object) = outcome.payload.as_object_mut() {
        object.insert("plan_authorization".to_owned(), authorization);
    } else {
        outcome.payload = serde_json::json!({
            "plan": outcome.payload,
            "plan_authorization": authorization,
        });
    }
    Ok(outcome)
}

fn find_plan_hash(value: &Value) -> Option<String> {
    match value {
        Value::Object(object) => object
            .get("plan_hash")
            .or_else(|| object.get("force_plan_hash"))
            .and_then(Value::as_str)
            .map(str::to_owned)
            .or_else(|| object.values().find_map(find_plan_hash)),
        Value::Array(values) => values.iter().find_map(find_plan_hash),
        _ => None,
    }
}

fn execute_mutation(
    application: &Application,
    request: SubmissionRequest,
    idempotency_key: &str,
    response: SyncSender<Result<OperationHandle, ControlPlaneError>>,
    status: &Arc<ExecutorStatus>,
    operation_deadline: Duration,
) {
    let request_sha256 = normalized_request_sha256(&request.normalized_request);
    let mut observer = AdmissionObserver {
        response: Some(response),
        status: Arc::clone(status),
        state_path: application.runtime().state_path.clone(),
        operation_deadline,
        _deadline_stop: None,
    };
    let result = application.execute_idempotent(
        request.execution,
        idempotency_key,
        &request_sha256,
        &mut observer,
    );
    if let Err(error) = result
        && let Some(response) = observer.response.take()
    {
        let _ = response.send(Err(ControlPlaneError::Application(error)));
    }
    *status
        .active_operation_id
        .lock()
        .expect("active operation mutex poisoned") = None;
}

struct AdmissionObserver {
    response: Option<SyncSender<Result<OperationHandle, ControlPlaneError>>>,
    status: Arc<ExecutorStatus>,
    state_path: PathBuf,
    operation_deadline: Duration,
    _deadline_stop: Option<SyncSender<()>>,
}

impl ExecutionObserver for AdmissionObserver {
    fn operation_started(&mut self, event: &OperationStarted) -> anyhow::Result<()> {
        *self
            .status
            .active_operation_id
            .lock()
            .expect("active operation mutex poisoned") = Some(event.handle.operation_id.clone());
        if event.handle.cancellable {
            let (stop, wait) = mpsc::sync_channel(0);
            let state_path = self.state_path.clone();
            let operation_id = event.handle.operation_id.clone();
            let deadline = self.operation_deadline;
            thread::spawn(move || {
                if wait.recv_timeout(deadline) == Err(mpsc::RecvTimeoutError::Timeout)
                    && let Ok(store) = StateStore::open(&state_path)
                {
                    let _ = store.request_operation_cancel(&operation_id);
                }
            });
            self._deadline_stop = Some(stop);
        }
        if let Some(response) = self.response.take() {
            let _ = response.send(Ok(event.handle.clone()));
        }
        Ok(())
    }
}

fn normalized_request_sha256(request: &Value) -> String {
    let encoded = serde_json::to_vec(request).expect("JSON values always serialize");
    hex::encode(Sha256::digest(encoded))
}

pub struct DaemonLease {
    state_path: PathBuf,
    lease_name: String,
    daemon_epoch: String,
}

impl DaemonLease {
    pub fn claim(
        state_path: &Path,
        lease_name: &str,
        worker_epoch: &str,
        owner_user_sid: &str,
    ) -> anyhow::Result<(Self, DaemonLeaseRecord)> {
        let daemon_epoch = format!("daemon-{}", Uuid::new_v4().simple());
        let store = StateStore::open(state_path)?;
        let record = store.claim_daemon_lease(
            lease_name,
            &daemon_epoch,
            worker_epoch,
            std::process::id(),
            owner_user_sid,
        )?;
        recover_orphaned_operations(&store, owner_user_sid)?;
        Ok((
            Self {
                state_path: state_path.to_path_buf(),
                lease_name: lease_name.to_owned(),
                daemon_epoch,
            },
            record,
        ))
    }

    pub fn update(&self, status: &str) -> anyhow::Result<DaemonLeaseRecord> {
        Ok(StateStore::open(&self.state_path)?.update_daemon_lease(
            &self.lease_name,
            &self.daemon_epoch,
            status,
        )?)
    }

    pub fn epoch(&self) -> &str {
        &self.daemon_epoch
    }
}

fn recover_orphaned_operations(store: &StateStore, owner_user_sid: &str) -> anyhow::Result<()> {
    for operation in store.active_operations()? {
        if operation.owner_user_sid.as_deref() != Some(owner_user_sid) {
            continue;
        }
        let Some(owner_pid) = operation.owner_pid else {
            continue;
        };
        let orphaned = match probe_owner_process(owner_pid)? {
            OwnerProcessProbe::NotRunning => true,
            OwnerProcessProbe::Alive { process_started_at } => operation
                .owner_process_started_at
                .is_some_and(|recorded| recorded != process_started_at),
            OwnerProcessProbe::Inaccessible { .. } => false,
        };
        if orphaned {
            store.interrupt_operation(
                &operation.operation_id,
                "the previous daemon owner exited before the new daemon epoch was claimed",
                "STOPPED_AT_PERSISTED_CHECKPOINT",
                &serde_json::json!([{
                    "action_code":"INSPECT_OPERATION_RECOVERY",
                    "parameters":{"operation_id":operation.operation_id},
                }]),
            )?;
        }
    }
    Ok(())
}

impl Drop for DaemonLease {
    fn drop(&mut self) {
        let _ = self.update("STOPPED");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        BackendFactory, Command, HostProcessContext, HypervisorProviderRegistration,
        ProjectCommand, SecretDisclosureAuthorization,
    };
    use anyhow::{Result, bail};
    use tempfile::tempdir;
    use winbranch_hypervisor::HypervisorBackend;

    fn unavailable_backend() -> Result<Box<dyn HypervisorBackend>> {
        bail!("backend should not open")
    }

    fn panicking_backend() -> Result<Box<dyn HypervisorBackend>> {
        panic!("simulated control worker panic")
    }

    fn validate_host_context(_context: &HostProcessContext) -> Result<()> {
        Ok(())
    }

    fn test_provider(backend_factory: BackendFactory) -> HypervisorProviderRegistration {
        HypervisorProviderRegistration::new(
            "test",
            "test-control",
            "TEST_ONLY",
            backend_factory,
            validate_host_context,
        )
    }

    fn host_context() -> Result<HostProcessContext> {
        Ok(HostProcessContext {
            username: "test".to_owned(),
            user_sid: "S-1-5-21-test".to_owned(),
            integrity_level: "medium".to_owned(),
            integrity_rid: 0x2000,
            elevated: false,
            process_started_at: 1,
        })
    }

    fn request(command: Command, _state_path: &Path) -> ExecutionRequest {
        ExecutionRequest {
            command,
            requested_project: None,
            explicit: false,
            host_memory_reserve_mb: None,
            secret_disclosure: SecretDisclosureAuthorization::Denied,
            credential_password: None,
            plan_authorization: None,
        }
    }

    #[test]
    fn pure_queries_bypass_the_worker_without_opening_the_backend() {
        let directory = tempdir().unwrap();
        let state_path = directory.path().join("state.db");
        let control = ControlPlane::start(
            ApplicationRuntime {
                workspace: directory.path().to_path_buf(),
                state_path: state_path.clone(),
                hypervisor_provider: test_provider(unavailable_backend),
                host_context_factory: host_context,
            },
            ControlExecutorConfig::default(),
        );
        let outcome = control
            .query(request(
                Command::Project {
                    command: ProjectCommand::List,
                },
                &state_path,
            ))
            .unwrap();
        assert_eq!(outcome.read_semantics.as_str(), "pure-state-read");
    }

    #[test]
    fn drain_atomically_closes_mutation_admission() {
        let directory = tempdir().unwrap();
        let state_path = directory.path().join("state.db");
        let control = ControlPlane::start(
            ApplicationRuntime {
                workspace: directory.path().to_path_buf(),
                state_path: state_path.clone(),
                hypervisor_provider: test_provider(unavailable_backend),
                host_context_factory: host_context,
            },
            ControlExecutorConfig::default(),
        );
        assert!(control.begin_drain(Some(Duration::from_secs(1))));
        assert!(control.begin_drain(Some(Duration::from_secs(1))));
        let deadline = Instant::now() + Duration::from_secs(1);
        while control.status().worker_alive && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        assert!(!control.status().worker_alive);
        assert_eq!(control.status().queued, 0);
        let error = control
            .submit(
                SubmissionRequest {
                    execution: request(
                        Command::Credential {
                            command: crate::CredentialCommand::Set {
                                credential_id: "test".to_owned(),
                                username: None,
                            },
                        },
                        &state_path,
                    ),
                    normalized_request: serde_json::json!({"endpoint":"credential.set"}),
                },
                "after-drain",
            )
            .unwrap_err();
        assert!(matches!(error, ControlPlaneError::Draining));
    }

    #[test]
    fn bounded_queue_reports_saturation_without_dropping_the_queued_job() {
        let directory = tempdir().unwrap();
        let runtime = ApplicationRuntime {
            workspace: directory.path().to_path_buf(),
            state_path: directory.path().join("state.db"),
            hypervisor_provider: test_provider(unavailable_backend),
            host_context_factory: host_context,
        };
        let (sender, _receiver) = mpsc::sync_channel(1);
        let status = Arc::new(ExecutorStatus {
            admission_gate: Mutex::new(()),
            accepting: AtomicBool::new(true),
            worker_alive: AtomicBool::new(true),
            shutdown_enqueued: AtomicBool::new(false),
            queued: AtomicUsize::new(0),
            active_jobs: AtomicUsize::new(0),
            active_operation_id: Mutex::new(None),
            queue_capacity: 1,
            worker_epoch: "worker-test".to_owned(),
        });
        let control = ControlPlane {
            application: Application::new(runtime),
            sender,
            status,
            config: ControlExecutorConfig {
                queue_capacity: 1,
                ..ControlExecutorConfig::default()
            },
        };
        let job = || {
            let (response, _result) = mpsc::sync_channel(1);
            WorkerJob::Query {
                request: request(
                    Command::Project {
                        command: ProjectCommand::List,
                    },
                    Path::new("unused"),
                ),
                response,
            }
        };
        control.enqueue(job()).unwrap();
        assert!(matches!(
            control.enqueue(job()).unwrap_err(),
            ControlPlaneError::QueueFull
        ));
        assert_eq!(control.status.queued.load(Ordering::Acquire), 1);
    }

    #[test]
    fn worker_panic_lowers_readiness_and_blocks_admission() {
        let directory = tempdir().unwrap();
        let control = ControlPlane::start(
            ApplicationRuntime {
                workspace: directory.path().to_path_buf(),
                state_path: directory.path().join("state.db"),
                hypervisor_provider: test_provider(panicking_backend),
                host_context_factory: host_context,
            },
            ControlExecutorConfig {
                query_timeout: Duration::from_millis(100),
                ..ControlExecutorConfig::default()
            },
        );
        assert!(matches!(
            control.query(request(Command::Doctor, Path::new("unused"))),
            Err(ControlPlaneError::QueryTimeout)
        ));
        for _ in 0..100 {
            if !control.status().worker_alive {
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        let status = control.status();
        assert!(!status.worker_alive);
        assert!(!status.ready);
        assert!(!status.accepting);
    }

    #[test]
    fn operation_deadline_requests_cooperative_cancellation() {
        let directory = tempdir().unwrap();
        let state_path = directory.path().join("state.db");
        let store = StateStore::open(&state_path).unwrap();
        let operation_request = serde_json::json!({"kind":"deadline-test"});
        let session = store
            .begin_operation_session(
                winbranch_state::NewOperation {
                    project_id: "lab",
                    branch_id: None,
                    operation: "deadline.test",
                    request: &operation_request,
                    previous_lifecycle: None,
                    checkpoint: "accepted",
                    owner_pid: 1,
                    owner_process_started_at: Some(1),
                    owner_user_sid: Some("S-1-test"),
                    safe_state: "NO_SIDE_EFFECTS_STARTED",
                    cancellable: true,
                },
                &["deadline/test".to_owned()],
            )
            .unwrap();
        let operation_id = session.record().operation_id.clone();
        let (response, _result) = mpsc::sync_channel(1);
        let mut observer = AdmissionObserver {
            response: Some(response),
            status: Arc::new(ExecutorStatus {
                admission_gate: Mutex::new(()),
                accepting: AtomicBool::new(true),
                worker_alive: AtomicBool::new(true),
                shutdown_enqueued: AtomicBool::new(false),
                queued: AtomicUsize::new(0),
                active_jobs: AtomicUsize::new(1),
                active_operation_id: Mutex::new(None),
                queue_capacity: 1,
                worker_epoch: "worker-test".to_owned(),
            }),
            state_path: state_path.clone(),
            operation_deadline: Duration::from_millis(10),
            _deadline_stop: None,
        };
        observer
            .operation_started(&OperationStarted {
                handle: OperationHandle {
                    operation_id: operation_id.clone(),
                    cancellable: true,
                },
            })
            .unwrap();
        for _ in 0..100 {
            if StateStore::open(&state_path)
                .unwrap()
                .operation(&operation_id)
                .unwrap()
                .is_some_and(|operation| {
                    operation.status == winbranch_state::OperationStatus::CancelRequested
                })
            {
                return;
            }
            thread::sleep(Duration::from_millis(5));
        }
        panic!("deadline watchdog did not request cancellation");
    }
}
