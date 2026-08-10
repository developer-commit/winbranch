use crate::*;
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use winbranch_application::*;

const PLAN_TTL: Duration = Duration::from_secs(300);

#[derive(Clone)]
pub struct ApiRouter {
    control: ControlPlane,
    token: String,
    started: Instant,
    shutdown_requested: Arc<AtomicBool>,
}

impl ApiRouter {
    pub fn new(control: ControlPlane, token: String) -> Result<Self, String> {
        if token.len() < 32 {
            return Err("local principal token must contain at least 32 bytes".to_owned());
        }
        Ok(Self {
            control,
            token,
            started: Instant::now(),
            shutdown_requested: Arc::new(AtomicBool::new(false)),
        })
    }

    pub fn control_plane(&self) -> &ControlPlane {
        &self.control
    }

    pub fn shutdown_requested(&self) -> bool {
        self.shutdown_requested.load(Ordering::Acquire)
    }

    pub fn handle(&self, request: ApiRequest) -> ApiResponse {
        if request.header("origin").is_some() {
            return self.error(
                401,
                "ORIGIN_REJECTED",
                "authentication",
                "browser Origin requests are not accepted by the local API",
                false,
                "NO_SIDE_EFFECTS_STARTED",
                None,
            );
        }
        let authorized = request
            .header("authorization")
            .and_then(|value| value.strip_prefix("Bearer "))
            .is_some_and(|candidate| constant_time_eq(candidate.as_bytes(), self.token.as_bytes()));
        if !authorized {
            return self.error(
                401,
                "AUTHENTICATION_REQUIRED",
                "authentication",
                "a valid local principal bearer token is required",
                false,
                "NO_SIDE_EFFECTS_STARTED",
                None,
            );
        }
        self.route(request)
    }

    fn route(&self, request: ApiRequest) -> ApiResponse {
        let (path, query) = split_target(&request.target);
        let segments = path
            .trim_matches('/')
            .split('/')
            .filter(|value| !value.is_empty())
            .collect::<Vec<_>>();
        let method = request.method.as_str();

        match (method, segments.as_slice()) {
            ("GET", ["admin", "v1", "status"]) => self.json(
                200,
                json!({
                    "pid": std::process::id(),
                    "version": env!("CARGO_PKG_VERSION"),
                    "uptime_seconds": self.started.elapsed().as_secs(),
                    "executor": self.control.status(),
                }),
            ),
            ("GET", ["admin", "v1", "health"]) => {
                let status = self.control.status();
                self.json(
                    if status.ready { 200 } else { 503 },
                    json!({"ready":status.ready,"executor":status}),
                )
            }
            ("POST", ["admin", "v1", "drain"]) => {
                let timeout = query
                    .get("timeout_seconds")
                    .and_then(|value| value.parse::<u64>().ok())
                    .map(Duration::from_secs);
                let drained = self.control.begin_drain(timeout);
                self.json(
                    if drained { 200 } else { 503 },
                    json!({"drained":drained,"executor":self.control.status()}),
                )
            }
            ("POST", ["admin", "v1", "shutdown"]) => {
                let drained = self.control.begin_drain(None);
                if drained {
                    self.shutdown_requested.store(true, Ordering::Release);
                }
                self.json(if drained { 200 } else { 503 }, json!({"shutdown":drained}))
            }
            ("GET", ["admin", "v1", "logs"]) => self.json(
                200,
                json!({
                    "kind":"log_location",
                    "path": std::env::var("WINBRANCH_LOG_PATH").ok(),
                }),
            ),
            ("GET", ["v1", "health", "live"]) => self.json(200, json!({"live": true})),
            ("GET", ["v1", "health", "ready"]) => {
                let status = self.control.status();
                self.json(
                    if status.ready { 200 } else { 503 },
                    json!({"ready": status.ready, "executor": status}),
                )
            }
            ("GET", ["v1", "system"]) => self.json(
                200,
                json!({
                    "version": env!("CARGO_PKG_VERSION"),
                    "uptime_seconds": self.started.elapsed().as_secs(),
                    "executor": self.control.status(),
                }),
            ),
            ("GET", ["v1", "openapi.json"]) => self.json(200, openapi_v1()),
            ("POST", ["v1", "system", "doctor"]) => {
                self.query(command_request(Command::Doctor, None, None))
            }
            ("GET", ["v1", "system", "privilege"]) => self.query(command_request(
                Command::Privilege {
                    command: PrivilegeCommand::Status,
                },
                None,
                None,
            )),
            ("GET", ["v1", "projects"]) => self.state_query(StateQueryRequest::Projects),
            ("GET", ["v1", "projects", project]) => self.state_query(StateQueryRequest::Project {
                project_id: (*project).to_owned(),
            }),
            ("GET", ["v1", "credentials", credential]) => self.query(command_request(
                Command::Credential {
                    command: CredentialCommand::Status {
                        credential_id: (*credential).to_owned(),
                    },
                },
                None,
                None,
            )),
            ("PUT", ["v1", "credentials", credential]) => {
                let body: CredentialSetRequest = match self.body(&request) {
                    Ok(body) => body,
                    Err(response) => return response,
                };
                let password_sha256 = hex::encode(Sha256::digest(body.password.as_bytes()));
                let normalized = json!({
                    "endpoint": "credential.set",
                    "credential_id": credential,
                    "username": body.username,
                    "password_sha256": password_sha256,
                });
                let execution = ExecutionRequest {
                    command: Command::Credential {
                        command: CredentialCommand::Set {
                            credential_id: (*credential).to_owned(),
                            username: body.username,
                        },
                    },
                    requested_project: None,
                    explicit: true,
                    host_memory_reserve_mb: None,
                    secret_disclosure: SecretDisclosureAuthorization::Denied,
                    credential_password: Some(body.password),
                    plan_authorization: None,
                };
                self.submit(&request, execution, normalized)
            }
            ("GET", ["v1", "isos"]) => self.query(command_request(
                Command::Iso {
                    command: IsoCommand::List,
                },
                None,
                None,
            )),
            ("GET", ["v1", "isos", iso]) => self.query(command_request(
                Command::Iso {
                    command: IsoCommand::Inspect {
                        iso_id: (*iso).to_owned(),
                    },
                },
                None,
                None,
            )),
            ("POST", ["v1", "isos:register"]) => {
                let body: IsoRegisterRequest = match self.body(&request) {
                    Ok(body) => body,
                    Err(response) => return response,
                };
                self.submit_serialized(
                    &request,
                    command_request(
                        Command::Iso {
                            command: IsoCommand::Register {
                                path: PathBuf::from(&body.path),
                            },
                        },
                        None,
                        None,
                    ),
                    "iso.register",
                    &body,
                )
            }
            ("POST", ["v1", "isos:scan"]) => self.submit(
                &request,
                command_request(
                    Command::Iso {
                        command: IsoCommand::Scan,
                    },
                    None,
                    None,
                ),
                json!({"endpoint":"iso.scan"}),
            ),
            ("GET", ["v1", "projects", project, "bases"]) => {
                self.state_query(StateQueryRequest::Bases {
                    project_id: (*project).to_owned(),
                })
            }
            ("POST", ["v1", "projects", project, "bases"]) => {
                let body: BaseCreateRequest = match self.body(&request) {
                    Ok(body) => body,
                    Err(response) => return response,
                };
                self.submit_serialized(
                    &request,
                    command_request(
                        Command::Base {
                            command: BaseCommand::Create {
                                spec: PathBuf::from(&body.spec_path),
                            },
                        },
                        Some(project),
                        None,
                    ),
                    "base.create",
                    &body,
                )
            }
            ("GET", ["v1", "projects", project, "bases", base]) => self.query(command_request(
                Command::Base {
                    command: BaseCommand::Status {
                        base_id: (*base).to_owned(),
                    },
                },
                Some(project),
                None,
            )),
            ("POST", ["v1", "projects", project, "bases", action])
                if action.ends_with(":resume") =>
            {
                let base = action.trim_end_matches(":resume");
                let body: BaseResumeRequest = match self.body_or_default(&request) {
                    Ok(body) => body,
                    Err(response) => return response,
                };
                self.submit_serialized(
                    &request,
                    command_request(
                        Command::Base {
                            command: BaseCommand::Resume {
                                base_id: base.to_owned(),
                                spec: body.spec_path.as_ref().map(PathBuf::from),
                            },
                        },
                        Some(project),
                        None,
                    ),
                    "base.resume",
                    &body,
                )
            }
            ("POST", ["v1", "projects", project, "bases", base, "destroy-plan"]) => self
                .plan_query(
                    command_request(
                        Command::Base {
                            command: BaseCommand::Destroy {
                                base_id: (*base).to_owned(),
                                confirm: false,
                                dry_run: true,
                                confirm_plan: None,
                            },
                        },
                        Some(project),
                        None,
                    ),
                    format!("base.destroy/{project}/{base}"),
                ),
            ("POST", ["v1", "projects", project, "bases", action])
                if action.ends_with(":destroy") =>
            {
                let base = action.trim_end_matches(":destroy");
                let body: PlanConfirmationRequest = match self.body(&request) {
                    Ok(body) => body,
                    Err(response) => return response,
                };
                self.submit_serialized(
                    &request,
                    authorize_plan(
                        command_request(
                            Command::Base {
                                command: BaseCommand::Destroy {
                                    base_id: base.to_owned(),
                                    confirm: false,
                                    dry_run: false,
                                    confirm_plan: Some(body.plan_hash.clone()),
                                },
                            },
                            Some(project),
                            None,
                        ),
                        Some(&body.plan_hash),
                        format!("base.destroy/{project}/{base}"),
                    ),
                    "base.destroy",
                    &body,
                )
            }
            ("GET", ["v1", "projects", project, "branches"]) => {
                self.state_query(StateQueryRequest::Branches {
                    project_id: (*project).to_owned(),
                })
            }
            ("POST", ["v1", "projects", project, "branches:clone"]) => {
                let body: BranchCloneRequest = match self.body(&request) {
                    Ok(body) => body,
                    Err(response) => return response,
                };
                let mode = match body.mode.as_str() {
                    "linked" => BranchCloneModeArg::Linked,
                    "full" => BranchCloneModeArg::Full,
                    _ => return self.bad_request("mode must be linked or full"),
                };
                self.submit_serialized(
                    &request,
                    command_request(
                        Command::Branch {
                            command: BranchCommand::Clone {
                                source_branch: body.source_branch.clone(),
                                source_snapshot: body.source_snapshot.clone(),
                                source_working: body.source_working,
                                checkpoint: body.checkpoint.clone(),
                                name: body.target_branch.clone(),
                                mode,
                                stop: body.stop,
                                no_use: true,
                            },
                        },
                        Some(project),
                        Some(&body.source_branch),
                    ),
                    "branch.clone",
                    &body,
                )
            }
            ("POST", ["v1", "projects", project, "branches"]) => {
                let body: BranchCreateRequest = match self.body(&request) {
                    Ok(body) => body,
                    Err(response) => return response,
                };
                self.submit_serialized(
                    &request,
                    command_request(
                        Command::Branch {
                            command: BranchCommand::Create {
                                base: body.base_id.clone(),
                                kb: body.kb.clone(),
                                name: body.branch_id.clone(),
                            },
                        },
                        Some(project),
                        None,
                    ),
                    "branch.create",
                    &body,
                )
            }
            ("GET", ["v1", "projects", project, "branches", branch]) => {
                self.query(command_request(
                    Command::Status {
                        branch: Some((*branch).to_owned()),
                    },
                    Some(project),
                    Some(branch),
                ))
            }
            ("POST", ["v1", "projects", project, "branches", action])
                if action.ends_with(":resume") =>
            {
                let branch = action.trim_end_matches(":resume");
                self.submit(
                    &request,
                    command_request(
                        Command::Branch {
                            command: BranchCommand::Resume {
                                branch_id: branch.to_owned(),
                            },
                        },
                        Some(project),
                        Some(branch),
                    ),
                    json!({"endpoint":"branch.resume","project":project,"branch":branch}),
                )
            }
            ("POST", ["v1", "projects", project, "branches", action])
                if action.ends_with(":start") =>
            {
                let branch = action.trim_end_matches(":start");
                let body: BranchStartRequest = match self.body_or_default(&request) {
                    Ok(body) => body,
                    Err(response) => return response,
                };
                let mut execution = command_request(
                    Command::Branch {
                        command: BranchCommand::Start {
                            branch: Some(branch.to_owned()),
                        },
                    },
                    Some(project),
                    Some(branch),
                );
                execution.host_memory_reserve_mb = body.host_memory_reserve_mb;
                self.submit_serialized(&request, execution, "branch.start", &body)
            }
            ("POST", ["v1", "projects", project, "branches", action])
                if action.ends_with(":stop") =>
            {
                let branch = action.trim_end_matches(":stop");
                let body: BranchStopRequest = match self.body_or_default(&request) {
                    Ok(body) => body,
                    Err(response) => return response,
                };
                self.submit_serialized(
                    &request,
                    authorize_plan(
                        command_request(
                            Command::Branch {
                                command: BranchCommand::Stop {
                                    branch: Some(branch.to_owned()),
                                    force: body.force,
                                    dry_run: false,
                                    confirm_plan: body.plan_hash.clone(),
                                },
                            },
                            Some(project),
                            Some(branch),
                        ),
                        body.plan_hash.as_deref(),
                        format!("branch.stop/{project}/{branch}"),
                    ),
                    "branch.stop",
                    &body,
                )
            }
            ("POST", ["v1", "projects", project, "branches", action])
                if action.ends_with(":stop-plan") =>
            {
                let branch = action.trim_end_matches(":stop-plan");
                let body: BranchStopRequest = match self.body_or_default(&request) {
                    Ok(body) => body,
                    Err(response) => return response,
                };
                if !body.force {
                    return self.bad_request("stop-plan requires force=true");
                }
                self.plan_query(
                    command_request(
                        Command::Branch {
                            command: BranchCommand::Stop {
                                branch: Some(branch.to_owned()),
                                force: body.force,
                                dry_run: true,
                                confirm_plan: None,
                            },
                        },
                        Some(project),
                        Some(branch),
                    ),
                    format!("branch.stop/{project}/{branch}"),
                )
            }
            ("POST", ["v1", "projects", project, "branches", action])
                if action.ends_with(":reset") =>
            {
                let branch = action.trim_end_matches(":reset");
                let body: BranchResetRequest = match self.body(&request) {
                    Ok(body) => body,
                    Err(response) => return response,
                };
                self.submit_serialized(
                    &request,
                    authorize_plan(
                        command_request(
                            Command::Snapshot {
                                command: SnapshotCommand::Checkout {
                                    reference: body.snapshot.clone(),
                                    branch: Some(branch.to_owned()),
                                    stop: body.stop,
                                    preserve_current_as: body.preserve_current_as.clone(),
                                    discard_working_state: body.discard_working_state,
                                    dry_run: false,
                                    confirm_plan: body.plan_hash.clone(),
                                },
                            },
                            Some(project),
                            Some(branch),
                        ),
                        body.plan_hash.as_deref(),
                        format!("branch.reset/{project}/{branch}"),
                    ),
                    "branch.reset",
                    &body,
                )
            }
            ("POST", ["v1", "projects", project, "branches", action])
                if action.ends_with(":reset-plan") =>
            {
                let branch = action.trim_end_matches(":reset-plan");
                let body: BranchResetRequest = match self.body(&request) {
                    Ok(body) => body,
                    Err(response) => return response,
                };
                self.plan_query(
                    command_request(
                        Command::Snapshot {
                            command: SnapshotCommand::Checkout {
                                reference: body.snapshot,
                                branch: Some(branch.to_owned()),
                                stop: false,
                                preserve_current_as: body.preserve_current_as,
                                discard_working_state: body.discard_working_state,
                                dry_run: true,
                                confirm_plan: None,
                            },
                        },
                        Some(project),
                        Some(branch),
                    ),
                    format!("branch.reset/{project}/{branch}"),
                )
            }
            ("POST", ["v1", "projects", project, "branches", action])
                if action.ends_with(":reconcile") =>
            {
                let branch = action.trim_end_matches(":reconcile");
                self.submit(
                    &request,
                    command_request(
                        Command::Snapshot {
                            command: SnapshotCommand::Reconcile {
                                branch: Some(branch.to_owned()),
                            },
                        },
                        Some(project),
                        Some(branch),
                    ),
                    json!({"endpoint":"branch.reconcile","project":project,"branch":branch}),
                )
            }
            (
                "POST",
                [
                    "v1",
                    "projects",
                    project,
                    "branches",
                    branch,
                    "destroy-plan",
                ],
            ) => self.plan_query(
                command_request(
                    Command::Branch {
                        command: BranchCommand::Destroy {
                            branch_id: (*branch).to_owned(),
                            confirm: false,
                            dry_run: true,
                            confirm_plan: None,
                        },
                    },
                    Some(project),
                    Some(branch),
                ),
                format!("branch.destroy/{project}/{branch}"),
            ),
            (
                "POST",
                [
                    "v1",
                    "projects",
                    project,
                    "branches",
                    branch,
                    "abandon-plan",
                ],
            ) => {
                let body: BranchAbandonRequest = match self.body(&request) {
                    Ok(body) => body,
                    Err(response) => return response,
                };
                let policy = match branch_abandon_policy(&body.policy) {
                    Some(policy) => policy,
                    None => return self.bad_request("policy must be keep, archive, or delete"),
                };
                self.plan_query(
                    command_request(
                        Command::Branch {
                            command: BranchCommand::Abandon {
                                branch_id: (*branch).to_owned(),
                                policy,
                                reason: body.reason,
                                dry_run: true,
                                confirm_plan: None,
                            },
                        },
                        Some(project),
                        Some(branch),
                    ),
                    format!("branch.abandon/{project}/{branch}"),
                )
            }
            ("POST", ["v1", "projects", project, "branches", action])
                if action.ends_with(":abandon") =>
            {
                let branch = action.trim_end_matches(":abandon");
                let body: BranchAbandonRequest = match self.body(&request) {
                    Ok(body) => body,
                    Err(response) => return response,
                };
                let policy = match branch_abandon_policy(&body.policy) {
                    Some(policy) => policy,
                    None => return self.bad_request("policy must be keep, archive, or delete"),
                };
                self.submit_serialized(
                    &request,
                    authorize_plan(
                        command_request(
                            Command::Branch {
                                command: BranchCommand::Abandon {
                                    branch_id: branch.to_owned(),
                                    policy,
                                    reason: body.reason.clone(),
                                    dry_run: false,
                                    confirm_plan: body.plan_hash.clone(),
                                },
                            },
                            Some(project),
                            Some(branch),
                        ),
                        body.plan_hash.as_deref(),
                        format!("branch.abandon/{project}/{branch}"),
                    ),
                    "branch.abandon",
                    &body,
                )
            }
            ("POST", ["v1", "projects", project, "branches", action])
                if action.ends_with(":destroy") =>
            {
                let branch = action.trim_end_matches(":destroy");
                let body: PlanConfirmationRequest = match self.body(&request) {
                    Ok(body) => body,
                    Err(response) => return response,
                };
                self.submit_serialized(
                    &request,
                    authorize_plan(
                        command_request(
                            Command::Branch {
                                command: BranchCommand::Destroy {
                                    branch_id: branch.to_owned(),
                                    confirm: false,
                                    dry_run: false,
                                    confirm_plan: Some(body.plan_hash.clone()),
                                },
                            },
                            Some(project),
                            Some(branch),
                        ),
                        Some(&body.plan_hash),
                        format!("branch.destroy/{project}/{branch}"),
                    ),
                    "branch.destroy",
                    &body,
                )
            }
            ("GET", ["v1", "operations"]) => {
                let project = match query.get("project") {
                    Some(value) => value.clone(),
                    None => return self.bad_request("project query parameter is required"),
                };
                self.state_query(StateQueryRequest::Operations {
                    project_id: project,
                    branch_id: query.get("branch").cloned(),
                })
            }
            ("GET", ["v1", "operations", operation]) => self.operation_snapshot(operation),
            ("GET", ["v1", "operations", operation, "events"]) => {
                let after = parse_u32(query.get("after"), 0);
                let limit = parse_u32(query.get("limit"), 100);
                match self.control.operation_events(operation, after, limit) {
                    Ok(events) => {
                        self.json(200, json!({"events": events, "after_sequence": after}))
                    }
                    Err(error) => self.control_error(error),
                }
            }
            ("GET", ["v1", "operations", operation, "stream"]) => {
                self.operation_stream(operation, &query)
            }
            ("POST", ["v1", "operations", action]) if action.ends_with(":cancel") => {
                self.cancel_operation(action.trim_end_matches(":cancel"))
            }
            ("POST", ["v1", "operations", action]) if action.ends_with(":recover") => {
                let operation = action.trim_end_matches(":recover");
                let body: OperationRecoverRequest = match self.body_or_default(&request) {
                    Ok(body) => body,
                    Err(response) => return response,
                };
                self.submit_serialized(
                    &request,
                    command_request(
                        Command::Operation {
                            command: OperationCommand::Recover {
                                operation_id: operation.to_owned(),
                                stale_after_seconds: body.stale_after_seconds.unwrap_or(30),
                            },
                        },
                        None,
                        None,
                    ),
                    "operation.recover",
                    &body,
                )
            }
            ("POST", ["v1", "operations", action]) if action.ends_with(":resume") => {
                let operation = action.trim_end_matches(":resume");
                self.submit(
                    &request,
                    command_request(
                        Command::Operation {
                            command: OperationCommand::Resume {
                                operation_id: operation.to_owned(),
                            },
                        },
                        None,
                        None,
                    ),
                    json!({"endpoint":"operation.resume","source_operation_id":operation}),
                )
            }
            ("GET", ["v1", "projects", project, "kb-candidates"]) => {
                let branch = query.get("branch").cloned();
                self.query(command_request(
                    Command::Kb {
                        command: KbCommand::Candidates {
                            branch: branch.clone(),
                        },
                    },
                    Some(project),
                    branch.as_deref(),
                ))
            }
            ("POST", ["v1", "projects", project, "kb-candidates:decide"]) => {
                let body: KbDecisionRequest = match self.body(&request) {
                    Ok(body) => body,
                    Err(response) => return response,
                };
                let branch = query.get("branch").cloned();
                let command = if body.decision.eq_ignore_ascii_case("select") {
                    KbCommand::Select {
                        branch: branch.clone(),
                        guid: body.guid.clone(),
                    }
                } else if body.decision.eq_ignore_ascii_case("reject") {
                    KbCommand::Reject {
                        branch: branch.clone(),
                        guid: body.guid.clone(),
                        reason: body.reason.clone().unwrap_or_default(),
                    }
                } else {
                    return self.bad_request("decision must be select or reject");
                };
                self.submit_serialized(
                    &request,
                    command_request(Command::Kb { command }, Some(project), branch.as_deref()),
                    "kb.decision",
                    &body,
                )
            }
            ("POST", ["v1", "snapshot-backups"]) => {
                let body: SnapshotBackupCreateRequest = match self.body(&request) {
                    Ok(body) => body,
                    Err(response) => return response,
                };
                self.submit_serialized(
                    &request,
                    command_request(
                        Command::Snapshot {
                            command: SnapshotCommand::Backup {
                                command: SnapshotBackupCommand::Create {
                                    reference: body.snapshot.clone(),
                                    branch: Some(body.branch_id.clone()),
                                    destination: PathBuf::from(&body.destination),
                                },
                            },
                        },
                        Some(&body.project_id),
                        Some(&body.branch_id),
                    ),
                    "snapshot.backup.create",
                    &body,
                )
            }
            ("POST", ["v1", "snapshot-backups", action]) if action.ends_with(":verify") => {
                let backup = action.trim_end_matches(":verify");
                let project = match self.project_for_backup(backup) {
                    Ok(project) => project,
                    Err(response) => return response,
                };
                let body: SnapshotBackupVerifyRequest = match self.body_or_default(&request) {
                    Ok(body) => body,
                    Err(response) => return response,
                };
                self.submit_serialized(
                    &request,
                    command_request(
                        Command::Snapshot {
                            command: SnapshotCommand::Backup {
                                command: SnapshotBackupCommand::Verify {
                                    backup_id: backup.to_owned(),
                                    restore_drill: body.restore_drill,
                                },
                            },
                        },
                        Some(&project),
                        None,
                    ),
                    "snapshot.backup.verify",
                    &body,
                )
            }
            ("POST", ["v1", "snapshot-backups", backup, "unbind-plan"]) => {
                let project = match self.project_for_backup(backup) {
                    Ok(project) => project,
                    Err(response) => return response,
                };
                self.plan_query(
                    command_request(
                        Command::Snapshot {
                            command: SnapshotCommand::Backup {
                                command: SnapshotBackupCommand::Unbind {
                                    backup_id: (*backup).to_owned(),
                                    dry_run: true,
                                    confirm_plan: None,
                                },
                            },
                        },
                        Some(&project),
                        None,
                    ),
                    format!("snapshot.backup.unbind/{backup}"),
                )
            }
            ("POST", ["v1", "snapshot-backups", action]) if action.ends_with(":unbind") => {
                let backup = action.trim_end_matches(":unbind");
                let project = match self.project_for_backup(backup) {
                    Ok(project) => project,
                    Err(response) => return response,
                };
                let body: PlanConfirmationRequest = match self.body(&request) {
                    Ok(body) => body,
                    Err(response) => return response,
                };
                self.submit_serialized(
                    &request,
                    authorize_plan(
                        command_request(
                            Command::Snapshot {
                                command: SnapshotCommand::Backup {
                                    command: SnapshotBackupCommand::Unbind {
                                        backup_id: backup.to_owned(),
                                        dry_run: false,
                                        confirm_plan: Some(body.plan_hash.clone()),
                                    },
                                },
                            },
                            Some(&project),
                            None,
                        ),
                        Some(&body.plan_hash),
                        format!("snapshot.backup.unbind/{backup}"),
                    ),
                    "snapshot.backup.unbind",
                    &body,
                )
            }
            ("POST", ["v1", "snapshot-backups", backup, "delete-plan"]) => {
                let project = match self.project_for_backup(backup) {
                    Ok(project) => project,
                    Err(response) => return response,
                };
                self.plan_query(
                    command_request(
                        Command::Snapshot {
                            command: SnapshotCommand::Backup {
                                command: SnapshotBackupCommand::Delete {
                                    backup_id: (*backup).to_owned(),
                                    dry_run: true,
                                    confirm_plan: None,
                                },
                            },
                        },
                        Some(&project),
                        None,
                    ),
                    format!("snapshot.backup.delete/{backup}"),
                )
            }
            ("POST", ["v1", "snapshot-backups", action]) if action.ends_with(":delete") => {
                let backup = action.trim_end_matches(":delete");
                let project = match self.project_for_backup(backup) {
                    Ok(project) => project,
                    Err(response) => return response,
                };
                let body: PlanConfirmationRequest = match self.body(&request) {
                    Ok(body) => body,
                    Err(response) => return response,
                };
                self.submit_serialized(
                    &request,
                    authorize_plan(
                        command_request(
                            Command::Snapshot {
                                command: SnapshotCommand::Backup {
                                    command: SnapshotBackupCommand::Delete {
                                        backup_id: backup.to_owned(),
                                        dry_run: false,
                                        confirm_plan: Some(body.plan_hash.clone()),
                                    },
                                },
                            },
                            Some(&project),
                            None,
                        ),
                        Some(&body.plan_hash),
                        format!("snapshot.backup.delete/{backup}"),
                    ),
                    "snapshot.backup.delete",
                    &body,
                )
            }
            ("POST", ["v1", "projects", project, "branches", action])
                if action.ends_with(":collect") =>
            {
                let branch = action.trim_end_matches(":collect");
                self.submit(
                    &request,
                    command_request(
                        Command::Collect {
                            branch: Some(branch.to_owned()),
                        },
                        Some(project),
                        Some(branch),
                    ),
                    json!({"endpoint":"collect","project":project,"branch":branch}),
                )
            }
            _ => self.route_branch_features(&request, method, &segments, &query),
        }
    }

    fn route_branch_features(
        &self,
        request: &ApiRequest,
        method: &str,
        segments: &[&str],
        query: &BTreeMap<String, String>,
    ) -> ApiResponse {
        let ["v1", "projects", project, "branches", branch, tail @ ..] = segments else {
            return self.error(
                404,
                "ROUTE_NOT_FOUND",
                "not_found",
                "endpoint does not exist",
                false,
                "NO_SIDE_EFFECTS_STARTED",
                None,
            );
        };
        match (method, tail) {
            ("GET", ["history"]) => self.query(command_request(
                Command::Branch {
                    command: BranchCommand::History {
                        branch_id: (*branch).to_owned(),
                    },
                },
                Some(project),
                Some(branch),
            )),
            ("POST", ["identity:refresh"]) => self.submit(
                request,
                command_request(
                    Command::Branch {
                        command: BranchCommand::Identity {
                            branch: Some((*branch).to_owned()),
                        },
                    },
                    Some(project),
                    Some(branch),
                ),
                json!({"endpoint":"branch.identity.refresh","project":project,"branch":branch}),
            ),
            ("POST", ["screenshot"]) => {
                let body: BranchScreenshotRequest = match self.body_or_default(request) {
                    Ok(body) => body,
                    Err(response) => return response,
                };
                self.submit_serialized(
                    request,
                    command_request(
                        Command::Branch {
                            command: BranchCommand::Screenshot {
                                branch: Some((*branch).to_owned()),
                                output: body.output.as_ref().map(PathBuf::from),
                            },
                        },
                        Some(project),
                        Some(branch),
                    ),
                    "branch.screenshot",
                    &body,
                )
            }
            ("POST", ["powershell"]) => {
                let body: BranchPowershellRequest = match self.body(request) {
                    Ok(body) => body,
                    Err(response) => return response,
                };
                self.submit_serialized(
                    request,
                    command_request(
                        Command::Branch {
                            command: BranchCommand::Powershell {
                                script: PathBuf::from(&body.script_path),
                                branch: Some((*branch).to_owned()),
                                timeout_seconds: body.timeout_seconds.unwrap_or(900),
                            },
                        },
                        Some(project),
                        Some(branch),
                    ),
                    "branch.powershell",
                    &body,
                )
            }
            ("GET", ["snapshots"]) => self.query(command_request(
                Command::Snapshot {
                    command: SnapshotCommand::List {
                        branch: Some((*branch).to_owned()),
                        live: query.get("live").is_some_and(|v| v == "true"),
                    },
                },
                Some(project),
                Some(branch),
            )),
            ("GET", ["snapshots", "tree"]) => self.query(command_request(
                Command::Snapshot {
                    command: SnapshotCommand::Tree {
                        branch: Some((*branch).to_owned()),
                        live: query.get("live").is_some_and(|v| v == "true"),
                    },
                },
                Some(project),
                Some(branch),
            )),
            ("GET", ["snapshots", "current"]) => self.query(command_request(
                Command::Snapshot {
                    command: SnapshotCommand::Current {
                        branch: Some((*branch).to_owned()),
                        live: query.get("live").is_some_and(|v| v == "true"),
                    },
                },
                Some(project),
                Some(branch),
            )),
            ("GET", ["snapshots", snapshot]) => self.query(command_request(
                Command::Snapshot {
                    command: SnapshotCommand::Show {
                        reference: (*snapshot).to_owned(),
                        branch: Some((*branch).to_owned()),
                        live: query.get("live").is_some_and(|v| v == "true"),
                    },
                },
                Some(project),
                Some(branch),
            )),
            ("GET", ["snapshots", snapshot, "protections"]) => self.query(command_request(
                Command::Snapshot {
                    command: SnapshotCommand::Protections {
                        reference: (*snapshot).to_owned(),
                        branch: Some((*branch).to_owned()),
                    },
                },
                Some(project),
                Some(branch),
            )),
            ("POST", ["snapshots"]) => {
                let body: SnapshotCreateRequest = match self.body(request) {
                    Ok(body) => body,
                    Err(response) => return response,
                };
                self.submit_serialized(
                    request,
                    command_request(
                        Command::Snapshot {
                            command: SnapshotCommand::Create {
                                name: body.name.clone(),
                                branch: Some((*branch).to_owned()),
                                description: body.description.clone(),
                                stop: body.stop,
                            },
                        },
                        Some(project),
                        Some(branch),
                    ),
                    "snapshot.create",
                    &body,
                )
            }
            ("POST", ["snapshots:checkout"]) => {
                let body: SnapshotCheckoutRequest = match self.body(request) {
                    Ok(body) => body,
                    Err(response) => return response,
                };
                self.submit_serialized(
                    request,
                    authorize_plan(
                        command_request(
                            Command::Snapshot {
                                command: SnapshotCommand::Checkout {
                                    reference: body.snapshot.clone(),
                                    branch: Some((*branch).to_owned()),
                                    stop: body.stop,
                                    preserve_current_as: body.preserve_current_as.clone(),
                                    discard_working_state: body.discard_working_state,
                                    dry_run: false,
                                    confirm_plan: body.plan_hash.clone(),
                                },
                            },
                            Some(project),
                            Some(branch),
                        ),
                        body.plan_hash.as_deref(),
                        format!("snapshot.checkout/{project}/{branch}"),
                    ),
                    "snapshot.checkout",
                    &body,
                )
            }
            ("POST", ["snapshots:checkout-plan"]) => {
                let body: SnapshotCheckoutRequest = match self.body(request) {
                    Ok(body) => body,
                    Err(response) => return response,
                };
                self.plan_query(
                    command_request(
                        Command::Snapshot {
                            command: SnapshotCommand::Checkout {
                                reference: body.snapshot,
                                branch: Some((*branch).to_owned()),
                                stop: false,
                                preserve_current_as: body.preserve_current_as,
                                discard_working_state: body.discard_working_state,
                                dry_run: true,
                                confirm_plan: None,
                            },
                        },
                        Some(project),
                        Some(branch),
                    ),
                    format!("snapshot.checkout/{project}/{branch}"),
                )
            }
            ("POST", ["snapshots:verify"]) => {
                let body: SnapshotVerifyRequest = match self.body_or_default(request) {
                    Ok(body) => body,
                    Err(response) => return response,
                };
                self.submit_serialized(
                    request,
                    command_request(
                        Command::Snapshot {
                            command: SnapshotCommand::Verify {
                                branch: Some((*branch).to_owned()),
                                start_and_return: body.start_and_return,
                            },
                        },
                        Some(project),
                        Some(branch),
                    ),
                    "snapshot.verify",
                    &body,
                )
            }
            ("POST", ["snapshots:reconcile"]) => self.submit(
                request,
                command_request(
                    Command::Snapshot {
                        command: SnapshotCommand::Reconcile {
                            branch: Some((*branch).to_owned()),
                        },
                    },
                    Some(project),
                    Some(branch),
                ),
                json!({"endpoint":"snapshot.reconcile","project":project,"branch":branch}),
            ),
            ("POST", ["snapshots:protect"]) => {
                let body: SnapshotProtectRequest = match self.body(request) {
                    Ok(body) => body,
                    Err(response) => return response,
                };
                self.submit_serialized(
                    request,
                    command_request(
                        Command::Snapshot {
                            command: SnapshotCommand::Protect {
                                reference: body.snapshot.clone(),
                                branch: Some((*branch).to_owned()),
                                require_backup: body.backup_id.clone(),
                            },
                        },
                        Some(project),
                        Some(branch),
                    ),
                    "snapshot.protect",
                    &body,
                )
            }
            ("POST", ["snapshots:unprotect-plan"]) => {
                let body: SnapshotUnprotectRequest = match self.body(request) {
                    Ok(body) => body,
                    Err(response) => return response,
                };
                self.plan_query(
                    command_request(
                        Command::Snapshot {
                            command: SnapshotCommand::Unprotect {
                                reference: body.snapshot,
                                branch: Some((*branch).to_owned()),
                                dry_run: true,
                                confirm_plan: None,
                            },
                        },
                        Some(project),
                        Some(branch),
                    ),
                    format!("snapshot.unprotect/{project}/{branch}"),
                )
            }
            ("POST", ["snapshots:unprotect"]) => {
                let body: SnapshotUnprotectRequest = match self.body(request) {
                    Ok(body) => body,
                    Err(response) => return response,
                };
                self.submit_serialized(
                    request,
                    authorize_plan(
                        command_request(
                            Command::Snapshot {
                                command: SnapshotCommand::Unprotect {
                                    reference: body.snapshot.clone(),
                                    branch: Some((*branch).to_owned()),
                                    dry_run: false,
                                    confirm_plan: body.plan_hash.clone(),
                                },
                            },
                            Some(project),
                            Some(branch),
                        ),
                        body.plan_hash.as_deref(),
                        format!("snapshot.unprotect/{project}/{branch}"),
                    ),
                    "snapshot.unprotect",
                    &body,
                )
            }
            ("POST", ["snapshots:delete-plan"]) => {
                let body: SnapshotDeleteRequest = match self.body(request) {
                    Ok(body) => body,
                    Err(response) => return response,
                };
                self.plan_query(
                    command_request(
                        Command::Snapshot {
                            command: SnapshotCommand::Delete {
                                reference: body.snapshot,
                                branch: Some((*branch).to_owned()),
                                dry_run: true,
                                confirm_plan: None,
                            },
                        },
                        Some(project),
                        Some(branch),
                    ),
                    format!("snapshot.delete/{project}/{branch}"),
                )
            }
            ("POST", ["snapshots:delete"]) => {
                let body: SnapshotDeleteRequest = match self.body(request) {
                    Ok(body) => body,
                    Err(response) => return response,
                };
                self.submit_serialized(
                    request,
                    authorize_plan(
                        command_request(
                            Command::Snapshot {
                                command: SnapshotCommand::Delete {
                                    reference: body.snapshot.clone(),
                                    branch: Some((*branch).to_owned()),
                                    dry_run: false,
                                    confirm_plan: body.plan_hash.clone(),
                                },
                            },
                            Some(project),
                            Some(branch),
                        ),
                        body.plan_hash.as_deref(),
                        format!("snapshot.delete/{project}/{branch}"),
                    ),
                    "snapshot.delete",
                    &body,
                )
            }
            ("POST", ["snapshot-tests"]) => {
                let body: SnapshotTestRequest = match self.body(request) {
                    Ok(body) => body,
                    Err(response) => return response,
                };
                self.submit_serialized(
                    request,
                    command_request(
                        Command::Snapshot {
                            command: SnapshotCommand::Test {
                                reference: body.snapshot.clone(),
                                branch: Some((*branch).to_owned()),
                                profile: PathBuf::from(&body.profile),
                                results: PathBuf::from(&body.results),
                            },
                        },
                        Some(project),
                        Some(branch),
                    ),
                    "snapshot.test",
                    &body,
                )
            }
            ("POST", ["snapshot-payload-tests"]) => {
                let body: SnapshotPayloadTestRequest = match self.body(request) {
                    Ok(body) => body,
                    Err(response) => return response,
                };
                let profile = match payload_execution_profile(&body.execution_profile) {
                    Some(profile) => profile,
                    None => return self.bad_request("execution_profile is invalid"),
                };
                self.submit_serialized(
                    request,
                    command_request(
                        Command::Snapshot {
                            command: SnapshotCommand::PayloadTest {
                                reference: body.snapshot.clone(),
                                source: PathBuf::from(&body.source),
                                name: body.name.clone(),
                                entry: body.entry.clone(),
                                argv: body.argv.clone(),
                                timeout_seconds: body.timeout_seconds.unwrap_or(900),
                                execution_profile: profile,
                                results: PathBuf::from(&body.results),
                                branch: Some((*branch).to_owned()),
                            },
                        },
                        Some(project),
                        Some(branch),
                    ),
                    "snapshot.payload_test",
                    &body,
                )
            }
            ("POST", ["snapshot-tests", action]) if action.ends_with(":recover") => {
                let test_run = action.trim_end_matches(":recover");
                self.submit(
                    request,
                    command_request(
                        Command::Snapshot {
                            command: SnapshotCommand::TestRecover {
                                test_run_id: test_run.to_owned(),
                            },
                        },
                        Some(project),
                        Some(branch),
                    ),
                    json!({
                        "endpoint":"snapshot.test.recover",
                        "project":project,
                        "branch":branch,
                        "test_run_id":test_run
                    }),
                )
            }
            ("GET", ["artifacts"]) => self.query(command_request(
                Command::Artifact {
                    command: ArtifactCommand::List {
                        branch: Some((*branch).to_owned()),
                    },
                },
                Some(project),
                Some(branch),
            )),
            ("POST", ["artifacts", action]) if action.ends_with(":verify") => {
                let artifact = action.trim_end_matches(":verify");
                self.query(command_request(
                    Command::Artifact {
                        command: ArtifactCommand::Verify {
                            artifact_id: artifact.to_owned(),
                        },
                    },
                    Some(project),
                    Some(branch),
                ))
            }
            ("POST", ["artifacts", action]) if action.ends_with(":export") => {
                let artifact = action.trim_end_matches(":export");
                let body: ArtifactExportRequest = match self.body(request) {
                    Ok(body) => body,
                    Err(response) => return response,
                };
                self.submit_serialized(
                    request,
                    command_request(
                        Command::Artifact {
                            command: ArtifactCommand::Export {
                                artifact_id: artifact.to_owned(),
                                destination: PathBuf::from(&body.destination),
                            },
                        },
                        Some(project),
                        Some(branch),
                    ),
                    "artifact.export",
                    &body,
                )
            }
            ("POST", ["artifacts:prune-plan"]) => self.plan_query(
                command_request(
                    Command::Artifact {
                        command: ArtifactCommand::Prune {
                            branch: Some((*branch).to_owned()),
                            dry_run: true,
                            confirm_plan: None,
                        },
                    },
                    Some(project),
                    Some(branch),
                ),
                format!("artifact.prune/{project}/{branch}"),
            ),
            ("POST", ["artifacts:prune"]) => {
                let body: ArtifactPruneRequest = match self.body(request) {
                    Ok(body) => body,
                    Err(response) => return response,
                };
                self.submit_serialized(
                    request,
                    authorize_plan(
                        command_request(
                            Command::Artifact {
                                command: ArtifactCommand::Prune {
                                    branch: Some((*branch).to_owned()),
                                    dry_run: false,
                                    confirm_plan: body.plan_hash.clone(),
                                },
                            },
                            Some(project),
                            Some(branch),
                        ),
                        body.plan_hash.as_deref(),
                        format!("artifact.prune/{project}/{branch}"),
                    ),
                    "artifact.prune",
                    &body,
                )
            }
            ("GET", ["debug"]) => self.query(command_request(
                Command::Debug {
                    command: DebugCommand::Status {
                        branch: Some((*branch).to_owned()),
                    },
                },
                Some(project),
                Some(branch),
            )),
            ("GET", ["debug", "connection"]) => self.query(command_request(
                Command::Debug {
                    command: DebugCommand::Connection {
                        branch: Some((*branch).to_owned()),
                        show_credential: false,
                        allow_redirect: false,
                    },
                },
                Some(project),
                Some(branch),
            )),
            ("POST", ["debug:enable"]) => self.submit(
                request,
                command_request(
                    Command::Debug {
                        command: DebugCommand::Guest {
                            command: DebugGuestCommand::Enable {
                                branch: Some((*branch).to_owned()),
                            },
                        },
                    },
                    Some(project),
                    Some(branch),
                ),
                json!({"endpoint":"debug.enable","project":project,"branch":branch}),
            ),
            ("POST", ["debug:disable"]) => self.submit(
                request,
                command_request(
                    Command::Debug {
                        command: DebugCommand::Guest {
                            command: DebugGuestCommand::Disable {
                                branch: Some((*branch).to_owned()),
                            },
                        },
                    },
                    Some(project),
                    Some(branch),
                ),
                json!({"endpoint":"debug.disable","project":project,"branch":branch}),
            ),
            ("GET", ["agent"]) => self.query(command_request(
                Command::Agent {
                    command: AgentCommand::Diagnostics {
                        branch: Some((*branch).to_owned()),
                    },
                },
                Some(project),
                Some(branch),
            )),
            ("GET", ["agent", "tcp"]) => self.query(command_request(
                Command::Agent {
                    command: AgentCommand::Tcp {
                        command: AgentTcpCommand::Status {
                            branch: Some((*branch).to_owned()),
                        },
                    },
                },
                Some(project),
                Some(branch),
            )),
            ("POST", ["agent", "tcp:enable"]) => {
                let body: AgentTcpEnableRequest = match self.body_or_default(request) {
                    Ok(body) => body,
                    Err(response) => return response,
                };
                self.submit_serialized(
                    request,
                    command_request(
                        Command::Agent {
                            command: AgentCommand::Tcp {
                                command: AgentTcpCommand::Enable {
                                    branch: Some((*branch).to_owned()),
                                    host_port: body.host_port.unwrap_or(24_921),
                                    guest_port: body.guest_port.unwrap_or(49_821),
                                },
                            },
                        },
                        Some(project),
                        Some(branch),
                    ),
                    "agent.tcp.enable",
                    &body,
                )
            }
            ("POST", ["agent", "tcp:disable"]) => self.submit(
                request,
                command_request(
                    Command::Agent {
                        command: AgentCommand::Tcp {
                            command: AgentTcpCommand::Disable {
                                branch: Some((*branch).to_owned()),
                            },
                        },
                    },
                    Some(project),
                    Some(branch),
                ),
                json!({"endpoint":"agent.tcp.disable","project":project,"branch":branch}),
            ),
            ("GET", ["agent", "tcp", "active"]) => self.query(command_request(
                Command::Agent {
                    command: AgentCommand::Tcp {
                        command: AgentTcpCommand::Active {
                            branch: Some((*branch).to_owned()),
                        },
                    },
                },
                Some(project),
                Some(branch),
            )),
            ("POST", ["agent", "tcp:cancel"]) => {
                let body: AgentRequestAction = match self.body(request) {
                    Ok(body) => body,
                    Err(response) => return response,
                };
                self.submit_serialized(
                    request,
                    command_request(
                        Command::Agent {
                            command: AgentCommand::Tcp {
                                command: AgentTcpCommand::Cancel {
                                    request_id: body.request_id.clone(),
                                    branch: Some((*branch).to_owned()),
                                },
                            },
                        },
                        Some(project),
                        Some(branch),
                    ),
                    "agent.tcp.cancel",
                    &body,
                )
            }
            ("GET", ["agent", "tcp", "journal"]) => {
                let Some(request_id) = query.get("request_id") else {
                    return self.bad_request("request_id query parameter is required");
                };
                self.query(command_request(
                    Command::Agent {
                        command: AgentCommand::Tcp {
                            command: AgentTcpCommand::Journal {
                                request_id: request_id.clone(),
                                branch: Some((*branch).to_owned()),
                            },
                        },
                    },
                    Some(project),
                    Some(branch),
                ))
            }
            ("GET", ["drivers"]) => self.query(command_request(
                Command::Driver {
                    command: DriverCommand::Inventory {
                        branch: Some((*branch).to_owned()),
                    },
                },
                Some(project),
                Some(branch),
            )),
            ("POST", ["drivers:collect"]) => {
                let body: DriverCollectRequest = match self.body(request) {
                    Ok(body) => body,
                    Err(response) => return response,
                };
                self.submit_serialized(
                    request,
                    command_request(
                        Command::Driver {
                            command: DriverCommand::Collect {
                                service: body.service.clone(),
                                branch: Some((*branch).to_owned()),
                            },
                        },
                        Some(project),
                        Some(branch),
                    ),
                    "driver.collect",
                    &body,
                )
            }
            ("GET", ["files"]) => self.query(command_request(
                Command::File {
                    command: FileCommand::Root {
                        branch: Some((*branch).to_owned()),
                    },
                },
                Some(project),
                Some(branch),
            )),
            ("POST", ["files:push-plan"]) => {
                let body: FilePushRequest = match self.body(request) {
                    Ok(body) => body,
                    Err(response) => return response,
                };
                self.plan_query(
                    command_request(
                        Command::File {
                            command: FileCommand::Put {
                                source: PathBuf::from(&body.host_source),
                                destination: body.guest_destination,
                                branch: Some((*branch).to_owned()),
                                create_dirs: body.create_dirs,
                                overwrite: body.overwrite,
                                dry_run: true,
                                confirm_plan: None,
                            },
                        },
                        Some(project),
                        Some(branch),
                    ),
                    format!("file.push/{project}/{branch}"),
                )
            }
            ("POST", ["files:push"]) => {
                let body: FilePushRequest = match self.body(request) {
                    Ok(body) => body,
                    Err(response) => return response,
                };
                self.submit_serialized(
                    request,
                    authorize_plan(
                        command_request(
                            Command::File {
                                command: FileCommand::Put {
                                    source: PathBuf::from(&body.host_source),
                                    destination: body.guest_destination.clone(),
                                    branch: Some((*branch).to_owned()),
                                    create_dirs: body.create_dirs,
                                    overwrite: body.overwrite,
                                    dry_run: false,
                                    confirm_plan: body.plan_hash.clone(),
                                },
                            },
                            Some(project),
                            Some(branch),
                        ),
                        body.plan_hash.as_deref(),
                        format!("file.push/{project}/{branch}"),
                    ),
                    "files.push",
                    &body,
                )
            }
            ("POST", ["files:pull-plan"]) => {
                let body: FilePullRequest = match self.body(request) {
                    Ok(body) => body,
                    Err(response) => return response,
                };
                self.plan_query(
                    command_request(
                        Command::File {
                            command: FileCommand::Get {
                                source: body.guest_source,
                                destination: PathBuf::from(&body.host_destination),
                                branch: Some((*branch).to_owned()),
                                create_dirs: body.create_dirs,
                                overwrite: body.overwrite,
                                dry_run: true,
                                confirm_plan: None,
                            },
                        },
                        Some(project),
                        Some(branch),
                    ),
                    format!("file.pull/{project}/{branch}"),
                )
            }
            ("POST", ["files:pull"]) => {
                let body: FilePullRequest = match self.body(request) {
                    Ok(body) => body,
                    Err(response) => return response,
                };
                self.submit_serialized(
                    request,
                    authorize_plan(
                        command_request(
                            Command::File {
                                command: FileCommand::Get {
                                    source: body.guest_source.clone(),
                                    destination: PathBuf::from(&body.host_destination),
                                    branch: Some((*branch).to_owned()),
                                    create_dirs: body.create_dirs,
                                    overwrite: body.overwrite,
                                    dry_run: false,
                                    confirm_plan: body.plan_hash.clone(),
                                },
                            },
                            Some(project),
                            Some(branch),
                        ),
                        body.plan_hash.as_deref(),
                        format!("file.pull/{project}/{branch}"),
                    ),
                    "files.pull",
                    &body,
                )
            }
            ("GET", ["payloads"]) => self.query(command_request(
                Command::Payload {
                    command: PayloadCommand::List {
                        branch: Some((*branch).to_owned()),
                    },
                },
                Some(project),
                Some(branch),
            )),
            ("POST", ["payloads:stage"]) => {
                let body: PayloadStageRequest = match self.body(request) {
                    Ok(body) => body,
                    Err(response) => return response,
                };
                self.submit_serialized(
                    request,
                    command_request(
                        Command::Payload {
                            command: PayloadCommand::Stage {
                                source: PathBuf::from(&body.source),
                                name: body.name.clone(),
                                entry: body.entry.clone(),
                                branch: Some((*branch).to_owned()),
                            },
                        },
                        Some(project),
                        Some(branch),
                    ),
                    "payload.stage",
                    &body,
                )
            }
            ("GET", ["payloads", payload]) => self.query(command_request(
                Command::Payload {
                    command: PayloadCommand::Show {
                        payload_id: (*payload).to_owned(),
                        branch: Some((*branch).to_owned()),
                    },
                },
                Some(project),
                Some(branch),
            )),
            ("GET", ["payloads", payload, "runs"]) => self.query(command_request(
                Command::Payload {
                    command: PayloadCommand::Runs {
                        payload_id: (*payload).to_owned(),
                        branch: Some((*branch).to_owned()),
                    },
                },
                Some(project),
                Some(branch),
            )),
            ("GET", ["payload-runs", run]) => self.query(command_request(
                Command::Payload {
                    command: PayloadCommand::RunShow {
                        run_id: (*run).to_owned(),
                        branch: Some((*branch).to_owned()),
                    },
                },
                Some(project),
                Some(branch),
            )),
            ("POST", ["payloads", action]) if action.ends_with(":run-plan") => {
                let payload = action.trim_end_matches(":run-plan");
                let body: PayloadRunRequest = match self.body(request) {
                    Ok(body) => body,
                    Err(response) => return response,
                };
                let profile = match payload_execution_profile(&body.execution_profile) {
                    Some(profile) => profile,
                    None => return self.bad_request("execution_profile is invalid"),
                };
                self.plan_query(
                    command_request(
                        Command::Payload {
                            command: PayloadCommand::Run {
                                payload_id: payload.to_owned(),
                                argv: body.argv,
                                timeout_seconds: body.timeout_seconds.unwrap_or(900),
                                execution_profile: profile,
                                dry_run: true,
                                confirm_plan: None,
                                branch: Some((*branch).to_owned()),
                            },
                        },
                        Some(project),
                        Some(branch),
                    ),
                    format!("payload.run/{project}/{branch}/{payload}"),
                )
            }
            ("POST", ["payloads", action]) if action.ends_with(":run") => {
                let payload = action.trim_end_matches(":run");
                let body: PayloadRunRequest = match self.body(request) {
                    Ok(body) => body,
                    Err(response) => return response,
                };
                let profile = match payload_execution_profile(&body.execution_profile) {
                    Some(profile) => profile,
                    None => return self.bad_request("execution_profile is invalid"),
                };
                self.submit_serialized(
                    request,
                    authorize_plan(
                        command_request(
                            Command::Payload {
                                command: PayloadCommand::Run {
                                    payload_id: payload.to_owned(),
                                    argv: body.argv.clone(),
                                    timeout_seconds: body.timeout_seconds.unwrap_or(900),
                                    execution_profile: profile,
                                    dry_run: false,
                                    confirm_plan: body.plan_hash.clone(),
                                    branch: Some((*branch).to_owned()),
                                },
                            },
                            Some(project),
                            Some(branch),
                        ),
                        body.plan_hash.as_deref(),
                        format!("payload.run/{project}/{branch}/{payload}"),
                    ),
                    "payload.run",
                    &body,
                )
            }
            ("POST", ["payloads", action]) if action.ends_with(":delete-plan") => {
                let payload = action.trim_end_matches(":delete-plan");
                self.plan_query(
                    command_request(
                        Command::Payload {
                            command: PayloadCommand::Delete {
                                payload_id: payload.to_owned(),
                                dry_run: true,
                                confirm_plan: None,
                                branch: Some((*branch).to_owned()),
                            },
                        },
                        Some(project),
                        Some(branch),
                    ),
                    format!("payload.delete/{project}/{branch}/{payload}"),
                )
            }
            ("POST", ["payloads", payload, "delete-plan"]) => self.plan_query(
                command_request(
                    Command::Payload {
                        command: PayloadCommand::Delete {
                            payload_id: (*payload).to_owned(),
                            dry_run: true,
                            confirm_plan: None,
                            branch: Some((*branch).to_owned()),
                        },
                    },
                    Some(project),
                    Some(branch),
                ),
                format!("payload.delete/{project}/{branch}/{payload}"),
            ),
            ("POST", ["payloads", action]) if action.ends_with(":delete") => {
                let payload = action.trim_end_matches(":delete");
                let body: PlanConfirmationRequest = match self.body(request) {
                    Ok(body) => body,
                    Err(response) => return response,
                };
                self.submit_serialized(
                    request,
                    authorize_plan(
                        command_request(
                            Command::Payload {
                                command: PayloadCommand::Delete {
                                    payload_id: payload.to_owned(),
                                    dry_run: false,
                                    confirm_plan: Some(body.plan_hash.clone()),
                                    branch: Some((*branch).to_owned()),
                                },
                            },
                            Some(project),
                            Some(branch),
                        ),
                        Some(&body.plan_hash),
                        format!("payload.delete/{project}/{branch}/{payload}"),
                    ),
                    "payload.delete",
                    &body,
                )
            }
            ("POST", ["payload-runs", action]) if action.ends_with(":recover") => {
                let run = action.trim_end_matches(":recover");
                let body: PayloadRecoverRequest = match self.body(request) {
                    Ok(body) => body,
                    Err(response) => return response,
                };
                self.submit_serialized(
                    request,
                    authorize_plan(
                        command_request(
                            Command::Payload {
                                command: PayloadCommand::RunRecover {
                                    run_id: run.to_owned(),
                                    dry_run: false,
                                    confirm_plan: Some(body.plan_hash.clone()),
                                    branch: Some((*branch).to_owned()),
                                },
                            },
                            Some(project),
                            Some(branch),
                        ),
                        Some(&body.plan_hash),
                        format!("payload.recover/{project}/{branch}/{run}"),
                    ),
                    "payload.run.recover",
                    &body,
                )
            }
            ("POST", ["payload-runs", action]) if action.ends_with(":recover-plan") => {
                let run = action.trim_end_matches(":recover-plan");
                self.plan_query(
                    command_request(
                        Command::Payload {
                            command: PayloadCommand::RunRecover {
                                run_id: run.to_owned(),
                                dry_run: true,
                                confirm_plan: None,
                                branch: Some((*branch).to_owned()),
                            },
                        },
                        Some(project),
                        Some(branch),
                    ),
                    format!("payload.recover/{project}/{branch}/{run}"),
                )
            }
            _ => self.error(
                404,
                "ROUTE_NOT_FOUND",
                "not_found",
                "endpoint does not exist",
                false,
                "NO_SIDE_EFFECTS_STARTED",
                None,
            ),
        }
    }

    fn state_query(&self, request: StateQueryRequest) -> ApiResponse {
        match self.control.state_query(request) {
            Ok(outcome) => self.json(200, outcome.payload),
            Err(error) => self.control_error(error),
        }
    }

    fn project_for_backup(&self, backup_id: &str) -> Result<String, ApiResponse> {
        match self.control.state_query(StateQueryRequest::SnapshotBackup {
            backup_id: backup_id.to_owned(),
        }) {
            Ok(outcome) => outcome.payload["backup"]["project_id"]
                .as_str()
                .map(str::to_owned)
                .ok_or_else(|| self.bad_request("snapshot backup has no project identity")),
            Err(error) => Err(self.control_error(error)),
        }
    }

    fn query(&self, request: ExecutionRequest) -> ApiResponse {
        match self.control.query(request) {
            Ok(outcome) => self.json(200, outcome.payload),
            Err(error) => self.control_error(error),
        }
    }

    fn plan_query(&self, request: ExecutionRequest, scope: String) -> ApiResponse {
        match self.control.plan_query(request, &scope, PLAN_TTL) {
            Ok(outcome) => self.json(200, outcome.payload),
            Err(error) => self.control_error(error),
        }
    }

    fn submit_serialized<T: Serialize>(
        &self,
        request: &ApiRequest,
        execution: ExecutionRequest,
        endpoint: &str,
        body: &T,
    ) -> ApiResponse {
        let (path, query) = split_target(&request.target);
        self.submit(
            request,
            execution,
            json!({"endpoint": endpoint, "path": path, "query": query, "request": body}),
        )
    }

    fn submit(
        &self,
        request: &ApiRequest,
        execution: ExecutionRequest,
        normalized_request: Value,
    ) -> ApiResponse {
        let Some(key) = request.header("idempotency-key") else {
            return self.error(
                400,
                "IDEMPOTENCY_KEY_REQUIRED",
                "validation",
                "Idempotency-Key header is required",
                false,
                "NO_SIDE_EFFECTS_STARTED",
                None,
            );
        };
        match self.control.submit(
            SubmissionRequest {
                execution,
                normalized_request,
            },
            key,
        ) {
            Ok(handle) => self.json(
                202,
                json!(OperationHandleDto {
                    operation_id: handle.operation_id,
                    cancellable: handle.cancellable
                }),
            ),
            Err(error) => self.control_error(error),
        }
    }

    fn operation_snapshot(&self, operation: &str) -> ApiResponse {
        match self.control.operation_snapshot(operation) {
            Ok(snapshot) => self.json(200, json!(snapshot)),
            Err(error) => self.control_error(error),
        }
    }

    fn cancel_operation(&self, operation: &str) -> ApiResponse {
        match self.control.request_cancel(operation) {
            Ok(snapshot) => self.json(200, json!(snapshot)),
            Err(error) => self.control_error(error),
        }
    }

    fn operation_stream(&self, operation: &str, query: &BTreeMap<String, String>) -> ApiResponse {
        let after = parse_u32(query.get("after"), 0);
        match self.control.operation_events(operation, after, 1_000) {
            Ok(events) => {
                let mut body = String::new();
                for event in events {
                    let event = api_wire_value(
                        serde_json::to_value(event).expect("operation event serializes"),
                    );
                    body.push_str(&format!(
                        "id: {}\nevent: progress\ndata: {}\n\n",
                        event["sequence"],
                        serde_json::to_string(&event).expect("event serializes")
                    ));
                }
                self.bytes(200, "text/event-stream; charset=utf-8", body.into_bytes())
            }
            Err(error) => self.control_error(error),
        }
    }

    fn body<T: DeserializeOwned>(&self, request: &ApiRequest) -> Result<T, ApiResponse> {
        if !request.header("content-type").is_some_and(|value| {
            value.eq_ignore_ascii_case("application/json")
                || value.to_ascii_lowercase().starts_with("application/json;")
        }) {
            return Err(self.bad_request("Content-Type must be application/json"));
        }
        serde_json::from_slice(&request.body)
            .map_err(|error| self.bad_request(&format!("invalid JSON body: {error}")))
    }

    fn body_or_default<T: DeserializeOwned + Default>(
        &self,
        request: &ApiRequest,
    ) -> Result<T, ApiResponse> {
        if request.body.is_empty() {
            Ok(T::default())
        } else {
            self.body(request)
        }
    }

    fn control_error(&self, error: ControlPlaneError) -> ApiResponse {
        match error {
            ControlPlaneError::Application(error) => {
                let status = application_status(&error.code);
                let next_actions = if error.next_actions.is_empty() {
                    Vec::new()
                } else {
                    vec![NextAction {
                        action_code: suggested_action_code(&error.code).to_owned(),
                        parameters: error.details.clone(),
                    }]
                };
                self.json(
                    status,
                    json!(ErrorEnvelope {
                        code: error.code,
                        category: error.category.to_owned(),
                        message: error.technical_message,
                        retryable: error.retryable,
                        safe_state: error.safe_state.to_owned(),
                        operation_id: error.operation_id,
                        details: error.details,
                        next_actions,
                    }),
                )
            }
            ControlPlaneError::QueueFull => self.error(
                429,
                "EXECUTOR_QUEUE_FULL",
                "busy",
                &error.to_string(),
                true,
                "NO_SIDE_EFFECTS_STARTED",
                None,
            ),
            ControlPlaneError::Draining => self.error(
                503,
                "DAEMON_DRAINING",
                "availability",
                &error.to_string(),
                true,
                "NO_SIDE_EFFECTS_STARTED",
                None,
            ),
            ControlPlaneError::WorkerUnavailable => self.error(
                503,
                "EXECUTOR_UNAVAILABLE",
                "availability",
                &error.to_string(),
                true,
                "CHECK_STATUS_BEFORE_RETRY",
                None,
            ),
            ControlPlaneError::AdmissionTimeout => self.error(
                503,
                "EXECUTOR_ADMISSION_TIMEOUT",
                "availability",
                &error.to_string(),
                true,
                "CHECK_OPERATION_BY_IDEMPOTENCY_KEY",
                None,
            ),
            ControlPlaneError::QueryTimeout => self.error(
                503,
                "EXECUTOR_QUERY_TIMEOUT",
                "availability",
                &error.to_string(),
                true,
                "NO_SIDE_EFFECTS_STARTED",
                None,
            ),
            ControlPlaneError::InvalidQuery => self.error(
                400,
                "QUERY_REQUIRED",
                "validation",
                &error.to_string(),
                false,
                "NO_SIDE_EFFECTS_STARTED",
                None,
            ),
        }
    }

    fn bad_request(&self, message: &str) -> ApiResponse {
        self.error(
            400,
            "INVALID_REQUEST",
            "validation",
            message,
            false,
            "NO_SIDE_EFFECTS_STARTED",
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn error(
        &self,
        status: u16,
        code: &str,
        category: &str,
        message: &str,
        retryable: bool,
        safe_state: &str,
        operation_id: Option<String>,
    ) -> ApiResponse {
        self.json(
            status,
            json!(ErrorEnvelope {
                code: code.to_owned(),
                category: category.to_owned(),
                message: message.to_owned(),
                retryable,
                safe_state: safe_state.to_owned(),
                operation_id,
                details: BTreeMap::new(),
                next_actions: Vec::new(),
            }),
        )
    }

    fn json(&self, status: u16, value: Value) -> ApiResponse {
        let value = api_wire_value(value);
        self.bytes(
            status,
            "application/json; charset=utf-8",
            serde_json::to_vec(&value).expect("JSON value serializes"),
        )
    }

    fn bytes(&self, status: u16, content_type: &str, body: Vec<u8>) -> ApiResponse {
        ApiResponse {
            status,
            headers: BTreeMap::from([
                ("content-type".to_owned(), content_type.to_owned()),
                ("cache-control".to_owned(), "no-store".to_owned()),
                ("x-content-type-options".to_owned(), "nosniff".to_owned()),
            ]),
            body,
        }
    }
}

fn command_request(
    command: Command,
    project: Option<&str>,
    _branch: Option<&str>,
) -> ExecutionRequest {
    ExecutionRequest {
        command,
        requested_project: project.map(str::to_owned),
        explicit: true,
        host_memory_reserve_mb: None,
        secret_disclosure: SecretDisclosureAuthorization::Denied,
        credential_password: None,
        plan_authorization: None,
    }
}

fn authorize_plan(
    mut request: ExecutionRequest,
    plan_hash: Option<&str>,
    scope: String,
) -> ExecutionRequest {
    request.plan_authorization = plan_hash.map(|plan_hash| PlanAuthorization {
        plan_hash: plan_hash.to_owned(),
        scope,
    });
    request
}

fn split_target(target: &str) -> (&str, BTreeMap<String, String>) {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let params = query
        .split('&')
        .filter(|value| !value.is_empty())
        .filter_map(|pair| {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            Some((percent_decode(key)?, percent_decode(value)?))
        })
        .collect();
    (path, params)
}

fn percent_decode(value: &str) -> Option<String> {
    let bytes = value.as_bytes();
    let mut output = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'%' if index + 2 < bytes.len() => {
                let high = (bytes[index + 1] as char).to_digit(16)?;
                let low = (bytes[index + 2] as char).to_digit(16)?;
                output.push((high * 16 + low) as u8);
                index += 3;
            }
            b'+' => {
                output.push(b' ');
                index += 1;
            }
            byte => {
                output.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8(output).ok()
}

fn parse_u32(value: Option<&String>, default: u32) -> u32 {
    value
        .and_then(|value| value.parse().ok())
        .unwrap_or(default)
}

fn branch_abandon_policy(value: &str) -> Option<BranchAbandonPolicyArg> {
    match value {
        "keep" => Some(BranchAbandonPolicyArg::Keep),
        "archive" => Some(BranchAbandonPolicyArg::Archive),
        "delete" => Some(BranchAbandonPolicyArg::Delete),
        _ => None,
    }
}

fn payload_execution_profile(value: &str) -> Option<PayloadExecutionProfileArg> {
    match value {
        "restricted" => Some(PayloadExecutionProfileArg::Restricted),
        "unrestricted_user" => Some(PayloadExecutionProfileArg::UnrestrictedUser),
        "unrestricted_system" => Some(PayloadExecutionProfileArg::UnrestrictedSystem),
        _ => None,
    }
}

fn api_wire_value(value: Value) -> Value {
    match value {
        Value::Object(mut object) => {
            for (key, value) in &mut object {
                if key == "next_actions"
                    && let Value::Array(actions) = value
                {
                    *actions = std::mem::take(actions)
                        .into_iter()
                        .map(|action| match action {
                            Value::String(action) => json!({
                                "action_code": legacy_action_code(&action),
                                "parameters": {},
                            }),
                            action => api_wire_value(action),
                        })
                        .collect();
                } else {
                    *value = api_wire_value(std::mem::take(value));
                }
            }
            Value::Object(object)
        }
        Value::Array(values) => Value::Array(values.into_iter().map(api_wire_value).collect()),
        Value::String(value) if value.contains("winbranch ") => Value::String(
            "Use the corresponding versioned API endpoint and structured next_actions.".to_owned(),
        ),
        value => value,
    }
}

fn legacy_action_code(action: &str) -> &'static str {
    if action.contains("snapshot verify") {
        "VERIFY_SNAPSHOT"
    } else if action.contains("snapshot reconcile") {
        "RECONCILE_SNAPSHOT"
    } else if action.contains("snapshot protections") {
        "GET_SNAPSHOT_PROTECTIONS"
    } else if action.contains("snapshot unprotect") {
        "PLAN_SNAPSHOT_UNPROTECT"
    } else if action.contains("branch start") {
        "START_BRANCH"
    } else if action.contains("branch stop") {
        "STOP_BRANCH"
    } else if action.contains("branch resume") {
        "RESUME_BRANCH"
    } else if action.contains("branch destroy") {
        "PLAN_BRANCH_DESTROY"
    } else if action.contains("operation show") {
        "GET_OPERATION"
    } else if action.contains("payload") {
        "INSPECT_PAYLOAD"
    } else if action.contains("debug connection") {
        "GET_DEBUG_CONNECTION"
    } else {
        "USE_API_ENDPOINT"
    }
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    let mut different = left.len() ^ right.len();
    for index in 0..left.len().max(right.len()) {
        different |= usize::from(
            left.get(index).copied().unwrap_or(0) ^ right.get(index).copied().unwrap_or(0),
        );
    }
    different == 0
}

fn application_status(code: &str) -> u16 {
    if code.contains("NOT_FOUND") || code.contains("DOES_NOT_EXIST") {
        404
    } else if code == "IDEMPOTENCY_CONFLICT"
        || code.contains("BUSY")
        || code.contains("LOCKED")
        || matches!(code, "PLAN_STALE" | "PLAN_EXPIRED" | "PLAN_NOT_ISSUED")
    {
        409
    } else if code.contains("PRECONDITION") || code.contains("REQUIRED") {
        412
    } else if code.contains("INVALID") || code == "USAGE_ERROR" {
        400
    } else {
        422
    }
}

fn suggested_action_code(code: &str) -> &'static str {
    if code == "IDEMPOTENCY_CONFLICT" {
        "USE_NEW_IDEMPOTENCY_KEY"
    } else if code.contains("PLAN") {
        "REQUEST_FRESH_PLAN"
    } else if code.contains("RECOVER") || code.contains("INTERRUPTED") {
        "INSPECT_OPERATION_RECOVERY"
    } else {
        "INSPECT_ERROR_DETAILS"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::{Result, bail};
    use tempfile::tempdir;
    use winbranch_hypervisor::HypervisorBackend;

    fn backend() -> Result<Box<dyn HypervisorBackend>> {
        bail!("backend unavailable")
    }
    fn validate_host(_context: &HostProcessContext) -> Result<()> {
        Ok(())
    }
    fn host() -> Result<HostProcessContext> {
        Ok(HostProcessContext {
            username: "test".into(),
            user_sid: "S-1-test".into(),
            integrity_level: "medium".into(),
            integrity_rid: 0x2000,
            elevated: false,
            process_started_at: 1,
        })
    }

    fn router() -> ApiRouter {
        let directory = tempdir().unwrap().keep();
        unsafe {
            std::env::set_var(
                "WINBRANCH_CREDENTIAL_KEY_PATH",
                directory.join("credential.key"),
            );
        }
        let control = ControlPlane::start(
            ApplicationRuntime {
                workspace: directory.clone(),
                state_path: directory.join("state.db"),
                hypervisor_provider: HypervisorProviderRegistration::new(
                    "test",
                    "test-control",
                    "TEST_ONLY",
                    backend,
                    validate_host,
                ),
                host_context_factory: host,
            },
            ControlExecutorConfig::default(),
        );
        ApiRouter::new(control, "a".repeat(32)).unwrap()
    }

    fn request(target: &str) -> ApiRequest {
        ApiRequest {
            method: "GET".into(),
            target: target.into(),
            headers: BTreeMap::from([
                ("authorization".into(), format!("Bearer {}", "a".repeat(32))),
                ("content-type".into(), "application/json".into()),
            ]),
            body: vec![],
        }
    }

    #[test]
    fn authentication_origin_and_openapi_contract_are_enforced() {
        let router = router();
        let mut missing = request("/v1/health/live");
        missing.headers.clear();
        assert_eq!(router.handle(missing).status, 401);
        let mut origin = request("/v1/health/live");
        origin
            .headers
            .insert("origin".into(), "http://localhost".into());
        assert_eq!(router.handle(origin).status, 401);
        assert_eq!(router.handle(request("/v1/openapi.json")).status, 200);
    }

    #[test]
    fn mutation_requires_idempotency_and_replays_the_durable_handle() {
        let router = router();
        let mut missing = request("/v1/credentials/lab-admin");
        missing.method = "PUT".into();
        missing.body = br#"{"username":"lab","password":"canary-one"}"#.to_vec();
        assert_eq!(router.handle(missing).status, 400);

        let mut first = request("/v1/credentials/lab-admin");
        first.method = "PUT".into();
        first
            .headers
            .insert("idempotency-key".into(), "credential-key".into());
        first.body = br#"{"username":"lab","password":"canary-one"}"#.to_vec();
        let first = router.handle(first);
        assert_eq!(first.status, 202);
        let first: OperationHandleDto = serde_json::from_slice(&first.body).unwrap();

        let mut replay = request("/v1/credentials/lab-admin");
        replay.method = "PUT".into();
        replay
            .headers
            .insert("idempotency-key".into(), "credential-key".into());
        replay.body = br#"{"username":"lab","password":"canary-one"}"#.to_vec();
        let replay = router.handle(replay);
        assert_eq!(replay.status, 202);
        let replay: OperationHandleDto = serde_json::from_slice(&replay.body).unwrap();
        assert_eq!(replay.operation_id, first.operation_id);

        let mut conflict = request("/v1/credentials/lab-admin");
        conflict.method = "PUT".into();
        conflict
            .headers
            .insert("idempotency-key".into(), "credential-key".into());
        conflict.body = br#"{"username":"lab","password":"canary-two"}"#.to_vec();
        let conflict = router.handle(conflict);
        assert_eq!(conflict.status, 409);
        assert!(!String::from_utf8_lossy(&conflict.body).contains("canary"));

        let mut terminal = false;
        for _ in 0..100 {
            let snapshot =
                router.handle(request(&format!("/v1/operations/{}", first.operation_id)));
            assert_eq!(snapshot.status, 200);
            let snapshot: Value = serde_json::from_slice(&snapshot.body).unwrap();
            if matches!(
                snapshot["status"].as_str(),
                Some("SUCCEEDED" | "FAILED" | "INTERRUPTED")
            ) {
                terminal = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(terminal, "credential operation did not become terminal");
        let events = router.handle(request(&format!(
            "/v1/operations/{}/events?after=0",
            first.operation_id
        )));
        assert_eq!(events.status, 200);
        let events: Value = serde_json::from_slice(&events.body).unwrap();
        let sequences = events["events"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|event| event["sequence"].as_u64())
            .collect::<Vec<_>>();
        assert!(!sequences.is_empty());
        let after = sequences[0];
        let stream = router.handle(request(&format!(
            "/v1/operations/{}/stream?after={after}",
            first.operation_id
        )));
        assert_eq!(stream.status, 200);
        let stream = String::from_utf8(stream.body).unwrap();
        let resumed = stream
            .lines()
            .filter_map(|line| line.strip_prefix("id: "))
            .map(|value| value.parse::<u64>().unwrap())
            .collect::<Vec<_>>();
        let expected = sequences
            .iter()
            .copied()
            .filter(|sequence| *sequence > after)
            .collect::<Vec<_>>();
        assert_eq!(resumed, expected);
        assert!(resumed.iter().all(|sequence| *sequence > after));
        assert!(resumed.windows(2).all(|pair| pair[0] < pair[1]));
    }

    #[test]
    fn legacy_cli_guidance_is_not_exposed_on_the_wire() {
        let value = api_wire_value(json!({
            "next_actions": ["winbranch snapshot verify --branch test --project lab"],
            "message": "run winbranch operation show op-1",
        }));
        assert_eq!(value["next_actions"][0]["action_code"], "VERIFY_SNAPSHOT");
        assert!(value["next_actions"][0]["parameters"].is_object());
        assert!(!value.to_string().contains("winbranch "));
    }
}
