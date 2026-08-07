use anyhow::{Result, bail};

mod args;
mod output;
mod progress;

use args::*;
use clap::{Parser, error::ErrorKind};
use output::*;
use progress::*;
use serde::Serialize;
use std::{
    collections::BTreeMap,
    env,
    io::IsTerminal,
    path::{Path, PathBuf},
    sync::atomic::AtomicU32,
};

static CTRL_C_COUNT: AtomicU32 = AtomicU32::new(0);

#[derive(Debug, Clone)]
struct CliRenderContext {
    json: bool,
    verbose: bool,
    jsonl_events: bool,
    locale: &'static str,
    target: Option<TargetSelection>,
    operation_id: Option<String>,
    read_semantics: &'static str,
}

impl Default for CliRenderContext {
    fn default() -> Self {
        Self {
            json: false,
            verbose: false,
            jsonl_events: false,
            locale: "en",
            target: None,
            operation_id: None,
            read_semantics: "unknown",
        }
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
struct CliErrorEnvelope {
    schema_version: u32,
    kind: &'static str,
    code: String,
    category: &'static str,
    locale: &'static str,
    message_key: String,
    message: String,
    technical_message: String,
    retryable: bool,
    safe_state: &'static str,
    operation_id: Option<String>,
    target: Option<TargetSelection>,
    details: BTreeMap<String, String>,
    next_actions: Vec<String>,
}

#[cfg(test)]
use serde_json::{Value, json};
#[cfg(test)]
use std::process::Command as ProcessCommand;
#[cfg(test)]
use std::sync::atomic::Ordering;
#[cfg(test)]
use winbranch_application::operation_stage_value;
#[cfg(test)]
use winbranch_application::{
    AgentCommand, AgentTcpCommand, ArtifactCommand, BranchCloneModeArg, BranchCommand, FileCommand,
    HostProcessContext, KbCommand, OperationCommand, PayloadCommand, PayloadExecutionProfileArg,
    PrivilegeRequirement, SnapshotBackupCommand, SnapshotCommand, command_uses_hypervisor,
    current_process_started_at, enforce_privilege_boundary, extract_integrity_rid, extract_sid,
    filesystem_path_evidence, guest_destination_evidence_paths, operation_failure_next_actions,
    operation_failure_safe_state, privilege_requirement, recover_operation,
    reject_host_debugger_process_control, resolve_project, resolve_target_selection,
    validate_explicit_intent,
};
use winbranch_application::{
    Application, ApplicationRuntime, Command, CredentialCommand, DebugCommand, ExecutionRequest,
    PresentationHint, SecretDisclosureAuthorization, TargetSelection, command_read_semantics,
    error_catalog, error_details as cli_error_details,
    error_next_actions as cli_error_next_actions, machine_error_code, syntactic_target_selection,
};
#[cfg(test)]
use winbranch_domain::content_hash;
#[cfg(test)]
use winbranch_state::{NewOperation, OperationStatus, StateStore};
#[cfg(test)]
use windows_sys::Win32::System::Console::CTRL_C_EVENT;
fn main() {
    let raw_arguments = env::args_os().collect::<Vec<_>>();
    let mut initial_context = CliRenderContext {
        json: raw_arguments.iter().any(|argument| argument == "--json"),
        ..CliRenderContext::default()
    };
    if raw_arguments
        .windows(2)
        .any(|pair| pair[0] == "--locale" && pair[1].to_string_lossy().eq_ignore_ascii_case("ko"))
    {
        initial_context.locale = "ko";
    }
    let worker = std::thread::Builder::new()
        .name("winbranch-cli".to_owned())
        .stack_size(16 * 1024 * 1024)
        .spawn(move || {
            let mut context = initial_context;
            let result = run(&mut context);
            (result, context)
        })
        .expect("failed to start WinBranch CLI worker");
    let (result, context) = match worker.join() {
        Ok(result) => result,
        Err(panic) => std::panic::resume_unwind(panic),
    };
    if let Err(error) = result {
        let envelope = cli_error_envelope(&format!("{error:#}"), &context);
        if context.json {
            println!(
                "{}",
                serde_json::to_string_pretty(&envelope)
                    .expect("CLI error envelope must be serializable")
            );
        } else {
            eprintln!(
                "Error [{} / {}]: {}",
                envelope.code, envelope.category, envelope.message
            );
            eprintln!("Safe state: {}", envelope.safe_state);
            if let Some(operation_id) = envelope.operation_id.as_deref() {
                eprintln!("Operation: {operation_id}");
            }
            if let Some(target) = envelope.target.as_ref() {
                eprintln!("Target: {}", target_selection_summary(target));
            }
            for (key, value) in &envelope.details {
                eprintln!("{}: {}", key.replace('_', " "), value);
            }
            for action in &envelope.next_actions {
                eprintln!("Next: {action}");
            }
        }
        std::process::exit(cli_error_exit_code(&envelope));
    }
}

fn run(context: &mut CliRenderContext) -> Result<()> {
    context.target = None;
    context.operation_id = None;
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
            ) =>
        {
            error.print()?;
            return Ok(());
        }
        Err(error) => bail!("USAGE_ERROR: {}", error.to_string().trim()),
    };
    context.json = cli.json;
    context.verbose = cli.verbose;
    context.jsonl_events = cli.events.is_some();
    context.locale = match cli.locale {
        LocaleArg::En => "en",
        LocaleArg::Ko => "ko",
    };
    context.read_semantics = command_read_semantics(&cli.command);
    context.target = Some(syntactic_target_selection(
        &cli.command,
        cli.project.as_deref(),
    ));
    let workspace = absolute(&cli.workspace)?;
    let state_path = if cli.state_db.is_absolute() {
        cli.state_db.clone()
    } else {
        workspace.join(&cli.state_db)
    };
    let allow_secret_redirect = match &cli.command {
        Command::Credential {
            command:
                CredentialCommand::Reveal { allow_redirect, .. }
                | CredentialCommand::Show { allow_redirect, .. },
        } => *allow_redirect,
        Command::Debug {
            command: DebugCommand::Connection { allow_redirect, .. },
        } => *allow_redirect,
        _ => false,
    };
    let secret_disclosure = if ensure_secret_output_allowed(allow_secret_redirect).is_ok() {
        SecretDisclosureAuthorization::Authorized
    } else {
        SecretDisclosureAuthorization::Denied
    };
    let credential_password = if matches!(
        &cli.command,
        Command::Credential {
            command: CredentialCommand::Set { .. }
        }
    ) {
        Some(rpassword::prompt_password("Windows VM password: ")?)
    } else {
        None
    };
    let application = Application::new(ApplicationRuntime {
        workspace,
        state_path: state_path.clone(),
        backend_factory: winbranch_vbox_backend::connect_default_backend,
        host_context_factory: winbranch_application::detect_host_process_context,
    });
    let mut observer = CliExecutionObserver::new(application.clone(), context);
    let outcome = application.execute(
        ExecutionRequest {
            command: cli.command,
            requested_project: cli.project,
            explicit: cli.explicit,
            host_memory_reserve_mb: cli.safe,
            secret_disclosure,
            credential_password,
        },
        &mut observer,
    )?;
    drop(observer);
    if let Some(target) = outcome.target {
        context.target = Some(target);
    }
    context.read_semantics = outcome.read_semantics.as_str();
    match outcome.presentation {
        PresentationHint::Generic => print(context, &outcome.payload),
        PresentationHint::SnapshotList => {
            print_snapshot_view(context, &outcome.payload, SnapshotViewKind::List)
        }
        PresentationHint::SnapshotTree => {
            print_snapshot_view(context, &outcome.payload, SnapshotViewKind::Tree)
        }
        PresentationHint::SnapshotCurrent => {
            print_snapshot_view(context, &outcome.payload, SnapshotViewKind::Current)
        }
        PresentationHint::SnapshotShow => print_snapshot_show(context, &outcome.payload),
    }
}

fn cli_error_envelope(message: &str, context: &CliRenderContext) -> CliErrorEnvelope {
    let code = machine_error_code(message).unwrap_or_else(|| "PRECONDITION_FAILED".to_owned());
    let (category, retryable, safe_state) = error_catalog(&code);
    let operation_id = context.operation_id.clone();
    let target = context.target.clone();
    let next_actions =
        cli_error_next_actions(&code, message, operation_id.as_deref(), target.as_ref());
    let locale = context.locale;
    CliErrorEnvelope {
        schema_version: 1,
        kind: "winbranch_error",
        message_key: format!("error.{}", code.to_ascii_lowercase()),
        message: localized_error_message(&code, message, locale),
        technical_message: message.to_owned(),
        code,
        category,
        locale,
        retryable,
        safe_state,
        operation_id,
        target,
        details: cli_error_details(message),
        next_actions,
    }
}

fn localized_error_message(code: &str, technical: &str, locale: &str) -> String {
    if locale != "ko" {
        return technical.to_owned();
    }
    match code {
        "USAGE_ERROR" => "명령 인수가 올바르지 않습니다. technical_message와 help를 확인하세요.",
        "PLAN_STALE" => "확인 계획이 현재 상태와 일치하지 않습니다. dry-run을 다시 수행하세요.",
        "MATERIALIZATION_PENDING" => {
            "현재 materialization은 검증 전이므로 guest 작업이 차단됐습니다."
        }
        "MATERIALIZATION_DRIFTED" | "MATERIALIZATION_HEAD_CHANGED" => {
            "저장 상태와 실제 snapshot/materialization 상태가 일치하지 않습니다."
        }
        "RESOURCE_LOCKED" | "OPERATION_LOCKED" | "BUSY" => {
            "다른 작업이 대상 리소스를 사용 중입니다. operation 정보를 확인하세요."
        }
        "SECRET_REDIRECT_BLOCKED" => "민감정보가 비대화형 출력으로 전달되는 것을 차단했습니다.",
        "HOST_DEBUGGER_EXTERNAL" => {
            "호스트 KD/WinDbg 프로세스는 사용자 책임입니다. debug connection으로 접속 명령을 확인하세요."
        }
        _ => "WinBranch 작업을 완료하지 못했습니다. technical_message와 next_actions를 확인하세요.",
    }
    .to_owned()
}

fn cli_error_exit_code(envelope: &CliErrorEnvelope) -> i32 {
    match envelope.category {
        "usage" => 2,
        "precondition" => 3,
        "busy" => 4,
        "user-action" => 5,
        "transient" => 6,
        "invariant" => 70,
        _ => 1,
    }
}

fn absolute(path: &Path) -> Result<PathBuf> {
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        Ok(env::current_dir()?.join(path))
    }
}

fn ensure_secret_output_allowed(allow_redirect: bool) -> Result<()> {
    if !std::io::stdout().is_terminal() && !allow_redirect {
        bail!(
            "SECRET_REDIRECT_BLOCKED: stdout is not an interactive terminal; rerun interactively or pass --allow-redirect only after protecting the destination"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_host_context() -> Result<HostProcessContext> {
        Ok(HostProcessContext {
            username: "test-user".to_owned(),
            user_sid: "S-1-5-21-test".to_owned(),
            integrity_level: "medium".to_owned(),
            integrity_rid: 0x2000,
            elevated: false,
            process_started_at: current_process_started_at()?,
        })
    }

    fn test_application(state_path: PathBuf) -> Application {
        let workspace = state_path
            .parent()
            .expect("test state path has a parent")
            .to_path_buf();
        Application::new(ApplicationRuntime {
            workspace,
            state_path,
            backend_factory: winbranch_vbox_backend::connect_default_backend,
            host_context_factory: test_host_context,
        })
    }

    #[cfg(windows)]
    struct KillOnDrop(Option<std::process::Child>);

    #[cfg(windows)]
    impl KillOnDrop {
        fn child_mut(&mut self) -> &mut std::process::Child {
            self.0.as_mut().expect("child process is present")
        }

        fn kill_and_wait(&mut self) -> std::process::ExitStatus {
            let child = self.child_mut();
            child.kill().expect("force-terminate owner process");
            child.wait().expect("wait for terminated owner process")
        }
    }

    #[cfg(windows)]
    impl Drop for KillOnDrop {
        fn drop(&mut self) {
            if let Some(child) = &mut self.0 {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }

    #[test]
    fn payload_cli_requires_explicit_intent_for_stage_and_run() {
        let stage = Cli::try_parse_from([
            "winbranch",
            "payload",
            "stage",
            "test.exe",
            "--name",
            "test.exe",
            "--branch",
            "lab",
            "--project",
            "project",
            "--explicit",
        ])
        .unwrap();
        assert!(validate_explicit_intent(&stage.command, stage.explicit).is_ok());
        assert!(command_uses_hypervisor(&stage.command));
        assert!(matches!(
            stage.command,
            Command::Payload {
                command: PayloadCommand::Stage { .. }
            }
        ));

        let implicit = Cli::try_parse_from([
            "winbranch",
            "payload",
            "stage",
            "test.exe",
            "--name",
            "test.exe",
            "--branch",
            "lab",
        ])
        .unwrap();
        assert!(validate_explicit_intent(&implicit.command, implicit.explicit).is_err());

        let plan = Cli::try_parse_from([
            "winbranch",
            "payload",
            "run",
            "payload-1",
            "--execution-profile",
            "unrestricted-system",
            "--arg=-leading-hyphen",
            "--timeout-seconds",
            "30",
            "--dry-run",
            "--branch",
            "lab",
            "--project",
            "project",
            "--explicit",
        ])
        .unwrap();
        assert_eq!(command_read_semantics(&plan.command), "pure-state-read");
        assert!(!command_uses_hypervisor(&plan.command));
        assert!(validate_explicit_intent(&plan.command, plan.explicit).is_ok());
        assert!(matches!(
            plan.command,
            Command::Payload {
                command: PayloadCommand::Run {
                    argv,
                    execution_profile: PayloadExecutionProfileArg::UnrestrictedSystem,
                    dry_run: true,
                    ..
                }
            } if argv == vec!["-leading-hyphen"]
        ));

        let recovery = Cli::try_parse_from([
            "winbranch",
            "payload",
            "run-recover",
            "payload-run-1",
            "--dry-run",
            "--branch",
            "lab",
            "--project",
            "project",
            "--explicit",
        ])
        .unwrap();
        assert_eq!(
            command_read_semantics(&recovery.command),
            "live-probe-no-persist"
        );
        assert!(command_uses_hypervisor(&recovery.command));
        assert!(validate_explicit_intent(&recovery.command, recovery.explicit).is_ok());

        let snapshot_payload = Cli::try_parse_from([
            "winbranch",
            "snapshot",
            "payload-test",
            "clean",
            "--source",
            "test.exe",
            "--name",
            "test.exe",
            "--arg=-leading",
            "--execution-profile",
            "unrestricted-user",
            "--results",
            r"C:\results",
            "--branch",
            "lab",
            "--project",
            "project",
            "--explicit",
        ])
        .unwrap();
        assert!(command_uses_hypervisor(&snapshot_payload.command));
        assert!(
            validate_explicit_intent(&snapshot_payload.command, snapshot_payload.explicit).is_ok()
        );
        assert!(matches!(
            snapshot_payload.command,
            Command::Snapshot {
                command: SnapshotCommand::PayloadTest {
                    argv,
                    execution_profile: PayloadExecutionProfileArg::UnrestrictedUser,
                    ..
                }
            } if argv == vec!["-leading"]
        ));
    }

    #[test]
    fn payload_human_summaries_surface_ids_blockers_and_exit_without_dumping_output() {
        let staged = json!({
            "payload":{
                "payload_id":"payload-1",
                "project_id":"lab",
                "branch_id":"branch",
                "materialization_id":"materialization-1",
                "entry_guest_path":r"C:\payload.exe",
                "manifest_sha256":"abcd",
                "file_count":1,
                "total_size_bytes":4,
            },
            "transfer":{},
        });
        let staged_summary = human_summary(&staged).unwrap();
        assert!(staged_summary.contains("Payload: payload-1"));
        assert!(staged_summary.contains("Manifest SHA-256: abcd"));

        let plan = json!({
            "project":"lab",
            "branch_id":"branch",
            "branch_instance_id":"instance-1",
            "materialization_id":"materialization-1",
            "payload_id":"payload-1",
            "execution_profile":"RESTRICTED",
            "execution_identity":"restricted runner",
            "timeout_seconds":30,
            "argv":[],
            "blockers":["PAYLOAD_RESTRICTED_RUNNER_UNAVAILABLE"],
            "risks":[],
            "plan_hash":"plan-hash",
        });
        let plan_summary = human_summary(&plan).unwrap();
        assert!(plan_summary.contains("BLOCKED: PAYLOAD_RESTRICTED_RUNNER_UNAVAILABLE"));
        assert!(plan_summary.contains("Confirm plan: plan-hash"));

        let result = json!({
            "plan":{
                "payload_id":"payload-1",
                "execution_profile":"UNRESTRICTED_USER",
                "execution_identity":"guest",
            },
            "run":{
                "run_id":"run-1",
                "status":"EXITED",
                "termination_kind":"EXITED",
                "exit_code":5,
                "result":{"stdout":"must-not-be-rendered"},
            },
            "stdout_artifact":{"relative_path":"payload-runs/run-1/stdout.txt"},
            "stderr_artifact":{"relative_path":"payload-runs/run-1/stderr.txt"},
        });
        let result_summary = human_summary(&result).unwrap();
        assert!(result_summary.contains("Exit code: 5"));
        assert!(!result_summary.contains("must-not-be-rendered"));
    }

    #[test]
    fn classic_serial_and_branch_powershell_commands_are_distinct() {
        let legacy = Cli::try_parse_from(["winbranch", "debug", "start", "--branch", "legacy"])
            .expect("legacy serial command remains accepted");
        assert!(matches!(
            legacy.command,
            Command::Debug {
                command: DebugCommand::Start { .. }
            }
        ));
        let start = Cli::try_parse_from(["winbranch", "branch", "start", "--branch", "lab"])
            .expect("branch start command is accepted");
        assert!(matches!(
            start.command,
            Command::Branch {
                command: BranchCommand::Start { .. }
            }
        ));
        let identity = Cli::try_parse_from(["winbranch", "branch", "identity", "--branch", "lab"])
            .expect("branch identity command is accepted");
        assert!(matches!(
            identity.command,
            Command::Branch {
                command: BranchCommand::Identity { .. }
            }
        ));
        let screenshot = Cli::try_parse_from([
            "winbranch",
            "branch",
            "screenshot",
            "--branch",
            "lab",
            "--output",
            "screen.png",
        ])
        .expect("branch screenshot command is accepted");
        assert!(matches!(
            screenshot.command,
            Command::Branch {
                command: BranchCommand::Screenshot { .. }
            }
        ));
        let force_stop =
            Cli::try_parse_from(["winbranch", "branch", "stop", "--branch", "lab", "--force"])
                .expect("explicit branch force stop is accepted");
        assert!(matches!(
            force_stop.command,
            Command::Branch {
                command: BranchCommand::Stop { force: true, .. }
            }
        ));
        let powershell = Cli::try_parse_from([
            "winbranch",
            "branch",
            "powershell",
            "--script",
            "inspect.ps1",
            "--branch",
            "branch-1",
        ])
        .expect("branch PowerShell command is accepted");
        assert!(matches!(
            powershell.command,
            Command::Branch {
                command: BranchCommand::Powershell { .. }
            }
        ));
        let branch_destroy =
            Cli::try_parse_from(["winbranch", "branch", "destroy", "branch-1", "--confirm"])
                .expect("canonical branch destroy command is accepted");
        assert!(matches!(
            branch_destroy.command,
            Command::Branch {
                command: BranchCommand::Destroy {
                    branch_id,
                    confirm: true,
                    ..
                }
            } if branch_id == "branch-1"
        ));
        let destroy_plan =
            Cli::try_parse_from(["winbranch", "branch", "destroy", "branch-1", "--dry-run"])
                .expect("branch destroy dry-run plan is accepted");
        assert!(matches!(
            destroy_plan.command,
            Command::Branch {
                command: BranchCommand::Destroy { dry_run: true, .. }
            }
        ));
        let destroy_confirm_plan = Cli::try_parse_from([
            "winbranch",
            "branch",
            "destroy",
            "branch-1",
            "--confirm-plan",
            "abc123",
        ])
        .expect("branch destroy plan hash confirmation is accepted");
        assert!(matches!(
            destroy_confirm_plan.command,
            Command::Branch {
                command: BranchCommand::Destroy {
                    confirm_plan: Some(hash),
                    ..
                }
            } if hash == "abc123"
        ));
        assert!(
            Cli::try_parse_from([
                "winbranch",
                "branch",
                "destroy",
                "branch-1",
                "--dry-run",
                "--confirm",
            ])
            .is_err()
        );
        let legacy_destroy = Cli::try_parse_from(["winbranch", "destroy", "branch-1", "--confirm"])
            .expect("legacy top-level destroy alias remains accepted");
        assert!(matches!(legacy_destroy.command, Command::Destroy { .. }));
        let connection = Cli::try_parse_from([
            "winbranch",
            "debug",
            "connection",
            "--branch",
            "branch-1",
            "--show-credential",
        ])
        .expect("debug connection output command is accepted");
        assert!(matches!(
            connection.command,
            Command::Debug {
                command: DebugCommand::Connection {
                    show_credential: true,
                    ..
                }
            }
        ));
        assert!(Cli::try_parse_from(["winbranch", "debug", "kdnet", "status"]).is_err());
        assert!(Cli::try_parse_from(["winbranch", "host-network", "create"]).is_err());
        let tcp = Cli::try_parse_from([
            "winbranch",
            "agent",
            "tcp",
            "enable",
            "--branch",
            "branch-1",
        ])
        .expect("agent TCP enable command is accepted");
        assert!(matches!(
            tcp.command,
            Command::Agent {
                command: AgentCommand::Tcp {
                    command: AgentTcpCommand::Enable { .. }
                }
            }
        ));

        let put = Cli::try_parse_from([
            "winbranch",
            "file",
            "put",
            "host-fixture",
            "fixtures/driver",
            "--branch",
            "branch-1",
            "--create-dirs",
        ])
        .expect("safe branch file put command is accepted");
        assert!(matches!(
            put.command,
            Command::File {
                command: FileCommand::Put {
                    create_dirs: true,
                    overwrite: false,
                    ..
                }
            }
        ));
        let get = Cli::try_parse_from([
            "winbranch",
            "file",
            "get",
            "fixtures/driver",
            "downloads/driver",
            "--branch",
            "branch-1",
            "--create-dirs",
        ])
        .expect("safe branch file get command is accepted");
        assert!(matches!(
            get.command,
            Command::File {
                command: FileCommand::Get {
                    create_dirs: true,
                    overwrite: false,
                    ..
                }
            }
        ));

        let operation_list =
            Cli::try_parse_from(["winbranch", "operation", "list", "--branch", "branch-1"])
                .expect("operation list command is accepted");
        assert!(matches!(
            operation_list.command,
            Command::Operation {
                command: OperationCommand::List {
                    branch: Some(branch)
                }
            } if branch == "branch-1"
        ));
        let operation_show = Cli::try_parse_from(["winbranch", "operation", "show", "op-123"])
            .expect("operation show command is accepted");
        assert!(matches!(
            operation_show.command,
            Command::Operation {
                command: OperationCommand::Show { operation_id }
            } if operation_id == "op-123"
        ));
        let operation_watch = Cli::try_parse_from([
            "winbranch",
            "operation",
            "watch",
            "op-123",
            "--timeout-seconds",
            "5",
        ])
        .expect("operation watch command is accepted");
        assert!(matches!(
            operation_watch.command,
            Command::Operation {
                command: OperationCommand::Watch {
                    operation_id,
                    timeout_seconds: Some(5),
                    ..
                }
            } if operation_id == "op-123"
        ));
        let operation_resume = Cli::try_parse_from(["winbranch", "operation", "resume", "op-123"])
            .expect("operation resume command is accepted");
        assert!(matches!(
            operation_resume.command,
            Command::Operation {
                command: OperationCommand::Resume { operation_id }
            } if operation_id == "op-123"
        ));
        assert!(
            Cli::try_parse_from([
                "winbranch",
                "operation",
                "recover",
                "op-123",
                "--stale-after-seconds",
                "1",
            ])
            .is_err()
        );
        let branch_resume = Cli::try_parse_from(["winbranch", "branch", "resume", "branch-1"])
            .expect("branch resume command is accepted");
        assert!(matches!(
            branch_resume.command,
            Command::Branch {
                command: BranchCommand::Resume { branch_id }
            } if branch_id == "branch-1"
        ));
        let kb_candidates =
            Cli::try_parse_from(["winbranch", "kb", "candidates", "--branch", "branch-1"])
                .expect("KB candidates command is accepted");
        assert!(matches!(
            kb_candidates.command,
            Command::Kb {
                command: KbCommand::Candidates {
                    branch: Some(branch)
                }
            } if branch == "branch-1"
        ));
        let kb_select = Cli::try_parse_from([
            "winbranch",
            "kb",
            "select",
            "--branch",
            "branch-1",
            "--guid",
            "7dfdd366-8a81-486b-9775-b2a119f40cd9",
        ])
        .expect("KB select command is accepted");
        assert!(matches!(
            kb_select.command,
            Command::Kb {
                command: KbCommand::Select { .. }
            }
        ));
        assert!(
            Cli::try_parse_from([
                "winbranch",
                "kb",
                "reject",
                "--branch",
                "branch-1",
                "--guid",
                "7dfdd366-8a81-486b-9775-b2a119f40cd9",
            ])
            .is_err()
        );
    }

    #[test]
    fn snapshot_tree_and_branch_clone_cli_contracts_parse() {
        let tree = Cli::try_parse_from([
            "winbranch",
            "snapshot",
            "tree",
            "--branch",
            "source",
            "--live",
            "--json",
        ])
        .expect("snapshot live tree command is accepted");
        assert!(matches!(
            tree.command,
            Command::Snapshot {
                command: SnapshotCommand::Tree { live: true, .. }
            }
        ));
        let checkout_plan = Cli::try_parse_from([
            "winbranch",
            "snapshot",
            "checkout",
            "PreTest",
            "--branch",
            "source",
            "--discard-working-state",
            "--dry-run",
        ])
        .expect("side-effect-free snapshot checkout plan is accepted");
        assert!(matches!(
            checkout_plan.command,
            Command::Snapshot {
                command: SnapshotCommand::Checkout {
                    dry_run: true,
                    discard_working_state: true,
                    ..
                }
            }
        ));
        assert!(
            Cli::try_parse_from([
                "winbranch",
                "snapshot",
                "checkout",
                "PreTest",
                "--dry-run",
                "--stop",
            ])
            .is_err(),
            "checkout planning must not stop the VM"
        );
        assert!(
            Cli::try_parse_from([
                "winbranch",
                "snapshot",
                "checkout",
                "PreTest",
                "--preserve-current-as",
                "SavedWorking",
                "--discard-working-state",
            ])
            .is_err(),
            "preserve and discard choices are mutually exclusive"
        );
        let protections = Cli::try_parse_from([
            "winbranch",
            "snapshot",
            "protections",
            "PreTest",
            "--branch",
            "source",
        ])
        .expect("snapshot protection provenance query is accepted");
        assert!(matches!(
            protections.command,
            Command::Snapshot {
                command: SnapshotCommand::Protections { .. }
            }
        ));
        let unprotect_plan = Cli::try_parse_from([
            "winbranch",
            "snapshot",
            "unprotect",
            "PreTest",
            "--branch",
            "source",
            "--dry-run",
        ])
        .expect("snapshot USER unprotect plan is accepted");
        assert!(matches!(
            unprotect_plan.command,
            Command::Snapshot {
                command: SnapshotCommand::Unprotect { dry_run: true, .. }
            }
        ));
        assert!(
            Cli::try_parse_from([
                "winbranch",
                "snapshot",
                "unprotect",
                "PreTest",
                "--dry-run",
                "--confirm-plan",
                "hash",
            ])
            .is_err()
        );
        let clone = Cli::try_parse_from([
            "winbranch",
            "branch",
            "clone",
            "--source-branch",
            "source",
            "--source-snapshot",
            "baseline",
            "--name",
            "target",
            "--mode",
            "full",
            "--stop",
        ])
        .expect("historical full clone command is accepted");
        assert!(matches!(
            clone.command,
            Command::Branch {
                command: BranchCommand::Clone {
                    mode: BranchCloneModeArg::Full,
                    stop: true,
                    no_use: false,
                    ..
                }
            }
        ));
        let clone_no_use = Cli::try_parse_from([
            "winbranch",
            "branch",
            "clone",
            "--source-branch",
            "source",
            "--source-snapshot",
            "baseline",
            "--name",
            "target",
            "--no-use",
        ])
        .unwrap();
        assert!(matches!(
            clone_no_use.command,
            Command::Branch {
                command: BranchCommand::Clone { no_use: true, .. }
            }
        ));
        assert!(
            Cli::try_parse_from([
                "winbranch",
                "branch",
                "clone",
                "--source-branch",
                "source",
                "--source-working",
                "--name",
                "target",
            ])
            .is_err(),
            "working-state clone must name its visible checkpoint"
        );
        let backup_create = Cli::try_parse_from([
            "winbranch",
            "snapshot",
            "backup",
            "create",
            "PreTest",
            "--branch",
            "source",
            "--destination",
            r"D:\winbranch-backups",
        ])
        .expect("snapshot backup create command is accepted");
        assert!(matches!(
            backup_create.command,
            Command::Snapshot {
                command: SnapshotCommand::Backup {
                    command: SnapshotBackupCommand::Create { .. }
                }
            }
        ));
        let snapshot_test = Cli::try_parse_from([
            "winbranch",
            "snapshot",
            "test",
            "PreTest",
            "--branch",
            "source",
            "--profile",
            r"C:\profiles\smoke.ps1",
            "--results",
            r"D:\winbranch-results",
        ])
        .expect("snapshot test command is accepted");
        assert!(matches!(
            snapshot_test.command,
            Command::Snapshot {
                command: SnapshotCommand::Test { .. }
            }
        ));
        let snapshot_test_recover = Cli::try_parse_from([
            "winbranch",
            "snapshot",
            "test-recover",
            "snapshot-test-run-1",
        ])
        .expect("snapshot test recovery command is accepted");
        assert!(matches!(
            snapshot_test_recover.command,
            Command::Snapshot {
                command: SnapshotCommand::TestRecover { .. }
            }
        ));
        let backup_verify = Cli::try_parse_from([
            "winbranch",
            "snapshot",
            "backup",
            "verify",
            "snapshot-backup-1",
            "--restore-drill",
        ])
        .expect("snapshot backup restore drill command is accepted");
        assert!(matches!(
            backup_verify.command,
            Command::Snapshot {
                command: SnapshotCommand::Backup {
                    command: SnapshotBackupCommand::Verify {
                        restore_drill: true,
                        ..
                    }
                }
            }
        ));
        let backup_unbind = Cli::try_parse_from([
            "winbranch",
            "snapshot",
            "backup",
            "unbind",
            "snapshot-backup-1",
            "--dry-run",
        ])
        .expect("snapshot backup binding-removal plan is accepted");
        assert!(matches!(
            backup_unbind.command,
            Command::Snapshot {
                command: SnapshotCommand::Backup {
                    command: SnapshotBackupCommand::Unbind { dry_run: true, .. }
                }
            }
        ));
        assert!(
            Cli::try_parse_from([
                "winbranch",
                "snapshot",
                "backup",
                "unbind",
                "snapshot-backup-1",
                "--dry-run",
                "--confirm-plan",
                "hash",
            ])
            .is_err()
        );
    }

    #[test]
    fn branch_identity_human_summary_makes_release_and_source_explicit() {
        let value = serde_json::json!({
            "project":"lab",
            "branch_id":"kb5073455",
            "identity":{"caption":"Microsoft Windows 11 Pro"},
            "live":true,
            "source":"live_agent",
            "machine_state":{"running":true},
            "windows":{
                "caption":"Microsoft Windows 11 Pro",
                "family":"Windows 11",
                "release":"22H2",
                "full_build":"22621.1",
                "edition":"Professional",
                "architecture":"x64",
                "installation_type":"Client",
                "consistency":"CONSISTENT",
                "warnings":[]
            }
        });
        let summary = human_summary(&value).expect("identity summary");
        assert!(summary.contains("Windows: Microsoft Windows 11 Pro"));
        assert!(summary.contains("Release: 22H2"));
        assert!(summary.contains("Build: 22621.1"));
        assert!(summary.contains("Source: live_agent (live)"));
    }

    #[test]
    fn snapshot_human_and_json_output_preserve_full_topology_identity() {
        let root = "11111111-1111-1111-1111-111111111111";
        let child = "22222222-2222-2222-2222-222222222222";
        let value = serde_json::json!({
            "schema_version":1,
            "project":"lab",
            "branch_id":"branch",
            "branch_instance_id":"branch-instance-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "vm_uuid":"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
            "source":"live",
            "classification":"MATCHED",
            "stored_snapshots":[
                {"snapshot_uuid":root,"name":"PreTest","parent_snapshot_uuid":null,"availability":"AVAILABLE"},
                {"snapshot_uuid":child,"name":"Branch-A","parent_snapshot_uuid":root,"availability":"AVAILABLE"}
            ],
            "current_materialization":{
                "materialization_id":"materialization-1",
                "origin":"CHECKOUT",
                "verification_state":"VERIFIED"
            },
            "working_node":{
                "current_snapshot_uuid":child,
                "modified":false,
                "power_state":"POWERED_OFF",
                "session_state_code":1,
                "working_fingerprint":"f".repeat(64)
            },
            "drift":[],
        });
        let summary = human_summary(&value).expect("snapshot summary");
        assert!(summary.contains("VM UUID: aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"));
        assert!(summary.contains(root));
        assert!(summary.contains(child));
        assert!(summary.contains(&format!("parent={root}")));
        assert!(summary.contains("Current snapshot UUID: 22222222-2222-2222-2222-222222222222"));
        assert!(summary.contains("Working node: modified=false power=POWERED_OFF session=1"));
        assert!(summary.contains("Materialization: materialization-1"));
        let json = serde_json::to_string_pretty(&value).unwrap();
        assert!(json.contains(root));
        assert!(json.contains(child));
        assert!(json.contains("current_snapshot_uuid"));
        assert!(json.contains("working_fingerprint"));
    }

    #[test]
    fn snapshot_list_tree_current_and_show_have_distinct_human_contracts() {
        let root = "11111111-1111-1111-1111-111111111111";
        let child = "22222222-2222-2222-2222-222222222222";
        let value = serde_json::json!({
            "schema_version":1,
            "project":"lab",
            "branch_id":"branch",
            "branch_instance_id":"instance",
            "vm_uuid":"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
            "source":"stored",
            "classification":"MATCHED",
            "stored_snapshots":[
                {"snapshot_uuid":root,"name":"PreTest","parent_snapshot_uuid":null,"role":"BASELINE","availability":"AVAILABLE"},
                {"snapshot_uuid":child,"name":"Branch-A","parent_snapshot_uuid":root,"role":"NORMAL","availability":"AVAILABLE","created_at":"2026-08-05T00:00:00Z","created_operation_id":"op-create"}
            ],
            "current_materialization":{
                "materialization_id":"materialization-1",
                "origin":"CLONE",
                "verification_state":"PENDING"
            },
            "working_node":{
                "current_snapshot_uuid":child,
                "modified":true,
                "power_state":"POWERED_OFF",
                "working_fingerprint":"f".repeat(64)
            }
        });
        let list = snapshot_view_summary(&value, SnapshotViewKind::List).unwrap();
        let tree = snapshot_view_summary(&value, SnapshotViewKind::Tree).unwrap();
        let current = snapshot_view_summary(&value, SnapshotViewKind::Current).unwrap();
        assert!(list.contains("Snapshot list"));
        assert!(list.contains("Available snapshots: 2"));
        assert!(tree.contains("Snapshot tree"));
        assert!(tree.contains("|-- PreTest") || tree.contains("\\-- PreTest"));
        assert!(tree.contains("Working: current=22222222-222"));
        assert!(current.contains("Snapshot current"));
        assert!(current.contains("assurance=UNVERIFIED"));
        assert!(current.contains("--start-and-return"));
        assert_ne!(list, tree);
        assert_ne!(tree, current);

        let show = snapshot_show_summary(&serde_json::json!({
            "snapshot": value["stored_snapshots"][1],
            "blockers": {
                "protection_reasons": ["USER", "BACKUP_REQUIRED:backup-1"],
                "active_linked_clone_edges": ["edge-1"]
            },
            "context": value
        }))
        .unwrap();
        assert!(show.contains("UUID: 22222222-2222-2222-2222-222222222222"));
        assert!(show.contains("Protection: USER"));
        assert!(show.contains("Linked clone: edge-1"));

        let legacy_delete_evidence = serde_json::json!({
            "origin":"CHECKOUT",
            "verification_state":"VERIFIED",
            "latest_verification_evidence":{
                "kind":"MANAGED_NON_CURRENT_LEAF_DELETE",
                "identity_verification":{"mode":"not-requested"}
            }
        });
        assert_eq!(
            materialization_assurance_value(legacy_delete_evidence.as_object().unwrap()),
            "COLD_STRUCTURAL"
        );
    }

    #[test]
    fn snapshot_plan_and_backup_renderers_surface_actions_and_failure_domains() {
        let checkout = snapshot_operation_summary(
            serde_json::json!({
                "project":"lab",
                "branch_id":"branch",
                "target_snapshot_uuid":"snapshot-1",
                "current_snapshot_uuid":"snapshot-2",
                "working_state_modified":true,
                "preserve_current_as":null,
                "discard_working_state":false,
                "plan_hash":"plan-1"
            })
            .as_object()
            .unwrap(),
        )
        .unwrap();
        assert!(checkout.contains("no changes made"));
        assert!(checkout.contains("Blocked: choose --preserve-current-as"));

        let checkout_result = snapshot_operation_summary(
            serde_json::json!({
                "schema_version":1,
                "project":"lab",
                "branch_id":"branch",
                "target":{"name":"PreTest","snapshot_uuid":"snapshot-1"},
                "preserved_snapshot":null,
                "materialization":{
                    "materialization_id":"materialization-1",
                    "origin":"CHECKOUT",
                    "verification_state":"PENDING"
                },
                "receipt":{
                    "outcome":"SUCCEEDED",
                    "subject_status":"PENDING",
                    "operation_id":"op-checkout",
                    "receipt_id":"receipt-checkout",
                    "plan_hash":"plan-checkout",
                    "warnings":["guest state is untrusted"],
                    "next_actions":["winbranch snapshot verify --branch branch --project lab"]
                }
            })
            .as_object()
            .unwrap(),
        )
        .unwrap();
        let checkout_lines = checkout_result.lines().collect::<Vec<_>>();
        assert_eq!(
            checkout_lines[checkout_lines.len() - 2],
            "Materialization gate: PENDING; guest-dependent commands remain blocked."
        );
        assert_eq!(
            checkout_lines.last().copied(),
            Some("Next: winbranch snapshot verify --branch branch --project lab")
        );

        let verify = snapshot_operation_summary(
            serde_json::json!({
                "schema_version":1,
                "project":"lab",
                "branch_id":"branch",
                "materialized_lifecycle":"READY",
                "materialization":{
                    "materialization_id":"materialization-1",
                    "origin":"CLONE",
                    "verification_state":"VERIFIED",
                    "latest_verification_evidence":{"guest":{"mode":"start-and-return"}}
                },
                "evidence":{
                    "guest":{
                        "mode":"start-and-return",
                        "returned_state":{"powered_off":true}
                    }
                },
                "receipt":{
                    "outcome":"SUCCEEDED",
                    "subject_status":"VERIFIED",
                    "operation_id":"op-verify",
                    "receipt_id":"receipt-verify",
                    "warnings":[],
                    "next_actions":[]
                }
            })
            .as_object()
            .unwrap(),
        )
        .unwrap();
        assert!(verify.contains("assurance=GUEST_START_AND_RETURN"));
        assert!(verify.contains("Verification: mode=start-and-return  final-power=PoweredOff"));

        let clone = snapshot_operation_summary(
            serde_json::json!({
                "schema_version":1,
                "project":"lab",
                "source_branch_id":"source",
                "source_snapshot":{"name":"PreTest","snapshot_uuid":"snapshot-1"},
                "target_branch_id":"target",
                "mode":"LINKED",
                "cursor_before":"source",
                "cursor_after":"target",
                "cursor_changed":true,
                "mandatory_verification":"winbranch snapshot verify --branch target --start-and-return --project lab",
                "materialization":{
                    "materialization_id":"materialization-clone",
                    "origin":"CLONE",
                    "verification_state":"PENDING"
                },
                "receipt":{
                    "outcome":"SUCCEEDED",
                    "subject_status":"PENDING_VERIFICATION",
                    "operation_id":"op-clone",
                    "receipt_id":"receipt-clone",
                    "warnings":[],
                    "next_actions":["winbranch snapshot verify --branch target --start-and-return --project lab"]
                }
            })
            .as_object()
            .unwrap(),
        )
        .unwrap();
        assert!(clone.contains("Target cursor: source -> target  changed=true"));
        assert!(clone.contains("Mandatory verification:"));
        assert!(clone.contains("--start-and-return"));

        let backup = snapshot_operation_summary(
            serde_json::json!({
                "schema_version":1,
                "project":"lab",
                "branch_id":"branch",
                "snapshot_uuid":"snapshot-1",
                "destination_root":"C:\\backup\\op",
                "backup":{
                    "backup_id":"backup-1",
                    "branch_instance_id":"instance-1",
                    "destination_failure_domain":"user-path:c:/backup",
                    "verified_at":null,
                    "manifest":{
                        "destination_failure_domain":"user-path:c:/backup",
                        "source_volume_failure_domain":"volume:c",
                        "destination_volume_failure_domain":"volume:c",
                        "physical_volume_separation":false,
                        "backup_machine_id":"backup-vm"
                    }
                },
                "receipt":{
                    "outcome":"SUCCEEDED",
                    "subject_status":"BACKUP_CREATED_UNVERIFIED",
                    "operation_id":"op-1",
                    "receipt_id":"receipt-1",
                    "plan_hash":"plan-1",
                    "warnings":["verify before relying on this backup"],
                    "next_actions":["winbranch snapshot backup verify backup-1 --restore-drill"]
                }
            })
            .as_object()
            .unwrap(),
        )
        .unwrap();
        assert!(backup.contains("Project / branch: lab / branch"));
        assert!(backup.contains("Physical volume separation: NO"));
        assert!(backup.contains("device-level failure isolation is not claimed"));
        assert!(backup.contains("Preserved cold backup VM: backup-vm"));
        assert!(backup.contains("Next: winbranch snapshot backup verify backup-1"));

        let backup_verify = snapshot_operation_summary(
            serde_json::json!({
                "schema_version":1,
                "project":"lab",
                "files_verified":[],
                "backup":{
                    "backup_id":"backup-1",
                    "branch_instance_id":"instance-1",
                    "verified_at":"2026-08-05T00:00:00Z",
                    "manifest":{}
                },
                "receipt":{
                    "outcome":"SUCCEEDED",
                    "subject_status":"BACKUP_HASH_VERIFIED",
                    "operation_id":"op-verify",
                    "receipt_id":"receipt-verify",
                    "warnings":[],
                    "next_actions":[]
                }
            })
            .as_object()
            .unwrap(),
        )
        .unwrap();
        assert!(backup_verify.contains("Project / branch: lab / instance-1"));

        let unbind_plan = snapshot_operation_summary(
            serde_json::json!({
                "schema_version":1,
                "project":"lab",
                "branch_id":"branch",
                "branch_instance_id":"instance-1",
                "backup_id":"backup-1",
                "snapshot_uuid":"snapshot-1",
                "backup_manifest_sha256":"manifest-hash",
                "backup_verified":true,
                "restore_drilled":true,
                "backup_protection_present":true,
                "blockers":{
                    "protection_reasons":["BACKUP_REQUIRED:backup-1"],
                    "active_linked_clone_edges":[]
                },
                "plan_hash":"unbind-plan"
            })
            .as_object()
            .unwrap(),
        )
        .unwrap();
        assert!(unbind_plan.contains("Snapshot backup unbind plan (no changes made)"));
        assert!(unbind_plan.contains("BACKUP_REQUIRED binding present: true"));
        assert!(unbind_plan.contains(
            "Next: winbranch snapshot backup unbind backup-1 --confirm-plan unbind-plan --project lab"
        ));
        assert!(unbind_plan.contains("backup data and the snapshot are preserved"));

        let unbind_result = snapshot_operation_summary(
            serde_json::json!({
                "schema_version":1,
                "backup_id":"backup-1",
                "snapshot_uuid":"snapshot-1",
                "removed_reason":"BACKUP_REQUIRED",
                "blockers":{
                    "protection_reasons":[],
                    "active_linked_clone_edges":[]
                },
                "plan":{
                    "project":"lab",
                    "branch_id":"branch",
                    "plan_hash":"unbind-plan"
                },
                "receipt":{
                    "outcome":"SUCCEEDED",
                    "subject_status":"BACKUP_PROTECTION_UNBOUND",
                    "operation_id":"op-unbind",
                    "receipt_id":"receipt-unbind",
                    "warnings":["backup record, backup files and source snapshot were preserved"],
                    "next_actions":["winbranch snapshot delete snapshot-1 --branch branch --dry-run --project lab"]
                }
            })
            .as_object()
            .unwrap(),
        )
        .unwrap();
        assert!(unbind_result.contains("Snapshot backup unbind result"));
        assert!(unbind_result.contains("Backup binding: backup-1"));
        assert!(unbind_result.contains("snapshot delete snapshot-1"));

        let backup_delete_plan = snapshot_operation_summary(
            serde_json::json!({
                "schema_version":1,
                "policy_version":"snapshot-backup-delete-v1",
                "project":"lab",
                "branch_id":"branch",
                "branch_instance_id":"instance-1",
                "backup_id":"backup-1",
                "snapshot_uuid":"snapshot-1",
                "backup_machine_id":"vm-1",
                "backup_machine_name":"winbranch-backup-one",
                "destination_root":"C:\\backup\\winbranch-backups\\op-one",
                "machine_registered":true,
                "estimated_reclaimed_bytes":1024,
                "backup_protection_present":false,
                "blockers":[],
                "plan_hash":"delete-plan"
            })
            .as_object()
            .unwrap(),
        )
        .unwrap();
        assert!(backup_delete_plan.contains("Snapshot backup delete plan (no changes made)"));
        assert!(backup_delete_plan.contains("Estimated reclaim: 1024 bytes"));
        assert!(backup_delete_plan.contains(
            "Next: winbranch snapshot backup delete backup-1 --confirm-plan delete-plan --project lab"
        ));

        let backup_delete_result = snapshot_operation_summary(
            serde_json::json!({
                "schema_version":1,
                "plan":{"project":"lab","branch_id":"branch","plan_hash":"delete-plan"},
                "backup":{"backup_id":"backup-1","branch_instance_id":"instance-1"},
                "reclaimed_bytes":1024,
                "receipt":{
                    "outcome":"SUCCEEDED",
                    "subject_status":"BACKUP_DELETED",
                    "operation_id":"op-delete",
                    "receipt_id":"receipt-delete",
                    "warnings":[],
                    "next_actions":[]
                }
            })
            .as_object()
            .unwrap(),
        )
        .unwrap();
        assert!(backup_delete_result.contains("Snapshot backup delete result"));
        assert!(backup_delete_result.contains("Backup: backup-1"));
        assert!(backup_delete_result.contains("Reclaimed backup payload: 1024 bytes"));
        assert!(!backup_delete_result.contains("Preserved cold backup VM"));
    }

    #[test]
    fn branch_receipt_distinguishes_create_compatibility_from_resume() {
        let value = serde_json::json!({
            "project": "lab",
            "branch_id": "kb5073455",
            "invocation": "branch.create",
            "execution_mode": "VERIFY_EXISTING_COMPATIBILITY",
            "compatibility_warning": "use the explicit resume command after interruption",
            "recovery_command": "winbranch branch resume kb5073455 --project lab",
            "requested_kb": "KB5073455",
            "state": "NEEDS_USER_ACTION",
            "clone": null,
            "reused": true,
            "machine_state": {"powered_off": true},
            "kb_pending": true,
            "kb_state": {"status": "NEEDS_USER_ACTION"},
            "memory_policy": {
                "guest_memory_mb": 4096,
                "reserve_mb": 4096,
                "source": "recipe_resolved"
            }
        });
        let summary = human_summary(&value).expect("branch receipt summary");
        assert!(summary.contains("Invocation: branch.create (VERIFY_EXISTING_COMPATIBILITY)"));
        assert!(summary.contains("Resources: reused"));
        assert!(summary.contains("Lifecycle: NEEDS_USER_ACTION"));
        assert!(summary.contains("Next: winbranch kb candidates --branch kb5073455 --project lab"));
        assert!(summary.contains("Resume: winbranch branch resume kb5073455 --project lab"));
    }

    #[test]
    fn branch_resume_required_operation_metadata_is_actionable() {
        assert_eq!(
            operation_failure_safe_state("BRANCH_RESUME_REQUIRED"),
            "NO_VM_OR_GUEST_SIDE_EFFECT_STARTED"
        );
        assert_eq!(
            operation_failure_next_actions(
                "BRANCH_RESUME_REQUIRED",
                "BRANCH_RESUME_REQUIRED: resume the existing branch",
                "op-123",
                "lab",
                Some("kb5073455"),
            ),
            serde_json::json!([
                "winbranch branch resume kb5073455 --project lab",
                "winbranch operation show op-123",
                "winbranch status --project lab --json",
            ])
        );
    }

    #[test]
    fn safe_memory_reserve_is_a_global_recipe_override() {
        let default =
            Cli::try_parse_from(["winbranch", "branch", "start", "--branch", "lab"]).unwrap();
        assert_eq!(default.safe, None);

        let safe = Cli::try_parse_from([
            "winbranch",
            "branch",
            "start",
            "--branch",
            "lab",
            "--safe",
            "2048",
        ])
        .unwrap();
        assert_eq!(safe.safe, Some(2048));
        assert!(
            Cli::try_parse_from([
                "winbranch",
                "branch",
                "start",
                "--branch",
                "lab",
                "--safe",
                "1023",
            ])
            .is_err()
        );
        assert!(Cli::try_parse_from(["winbranch", "branch", "start", "--safe",]).is_err());
    }

    #[test]
    fn workspace_state_project_and_explicit_are_truly_global() {
        let parsed = Cli::try_parse_from([
            "winbranch",
            "status",
            "--state-db",
            "state/custom.db",
            "--workspace",
            "lab",
            "--project",
            "project-a",
            "--explicit",
        ])
        .expect("global context options are accepted after the command");
        assert_eq!(parsed.state_db, PathBuf::from("state/custom.db"));
        assert_eq!(parsed.workspace, PathBuf::from("lab"));
        assert_eq!(parsed.project.as_deref(), Some("project-a"));
        assert!(parsed.explicit);
    }

    #[test]
    fn convenience_project_selection_is_unambiguous_and_explicit_mode_is_strict() {
        let store = StateStore::open_memory().unwrap();
        assert!(resolve_project(&store, None, false).is_err());
        store
            .save_project("only-project", "hash", &serde_json::json!({}))
            .unwrap();
        assert_eq!(
            resolve_project(&store, None, false).unwrap(),
            "only-project"
        );
        assert!(resolve_project(&store, None, true).is_err());
        assert_eq!(
            resolve_project(&store, Some("chosen"), true).unwrap(),
            "chosen"
        );
        store
            .save_project("second-project", "hash", &serde_json::json!({}))
            .unwrap();
        assert!(resolve_project(&store, None, false).is_err());
    }

    #[test]
    fn status_human_summary_is_compact_but_preserves_actionable_state() {
        let value = serde_json::json!({
            "project": "lab",
            "current_branch": "kb",
            "bases": [{
                "record": {"base_id": "base", "state": "SEALED"},
                "memory_policy": {
                    "guest_memory_mb": 4096,
                    "reserve_mb": 4096,
                    "source": "recipe_resolved"
                },
                "live": {"powered_off": true},
                "drift": []
            }],
            "branches": [{
                "record": {
                    "branch_id": "kb",
                    "state": "NEEDS_USER_ACTION",
                    "kb_number": "KB5073455",
                    "kb_state": {"status": "NEEDS_USER_ACTION"}
                },
                "lifecycle": {"warning": null},
                "capabilities": {"guest_debug": {"enabled": true}},
                "materialization": {
                    "record": {
                        "materialization_id": "materialization-1",
                        "origin": "CLONE",
                        "verification_state": "PENDING"
                    },
                    "assurance": "UNVERIFIED",
                    "next_actions": [
                        "winbranch snapshot verify --branch kb --start-and-return --project lab"
                    ]
                },
                "memory_policy": {
                    "guest_memory_mb": 4096,
                    "reserve_mb": 2048,
                    "source": "command_override"
                },
                "live": {"powered_off": true},
                "drift": []
            }],
            "operations": [{
                "operation_id": "op-1",
                "operation": "branch.create",
                "status": "FAILED",
                "checkpoint": "kb_candidate_search",
                "heartbeat_at": "2026-08-03T00:00:00Z",
                "error_message": "catalog unavailable",
                "safe_state": "CHECK_STATUS_BEFORE_RETRY",
                "retryable": true,
                "next_actions": ["winbranch operation resume op-1"]
            }]
        });
        let summary = human_summary(&value).unwrap();
        assert!(summary.contains("Project: lab"));
        assert!(summary.contains("base  state=SEALED  vm=PoweredOff"));
        assert!(summary.contains("kb=KB5073455"));
        assert!(summary.contains("kb-status=NEEDS_USER_ACTION"));
        assert!(summary.contains("Next: winbranch kb candidates --branch kb"));
        assert!(summary.contains("Next: winbranch kb select --branch kb --guid <GUID>"));
        assert!(summary.contains("debug=enabled"));
        assert!(summary.contains("Materialization: materializa"));
        assert!(summary.contains("origin=CLONE"));
        assert!(summary.contains("assurance=UNVERIFIED"));
        assert!(summary.contains(
            "Next: winbranch snapshot verify --branch kb --start-and-return --project lab"
        ));
        assert!(summary.contains("memory=4096+2048MiB(command_override)"));
        assert!(summary.contains("Latest operation: op-1  FAILED"));
        assert!(summary.contains("checkpoint=kb_candidate_search"));
        assert!(summary.contains("Error: catalog unavailable"));
        assert!(summary.contains("Next: winbranch operation resume op-1"));
        assert!(summary.contains("Use --json"));
    }

    #[test]
    fn privilege_boundaries_keep_vbox_control_separate_from_external_debugger_guidance() {
        let branch_start = Cli::try_parse_from(["winbranch", "branch", "start"]).unwrap();
        assert!(command_uses_hypervisor(&branch_start.command));
        assert_eq!(
            privilege_requirement(&branch_start.command),
            PrivilegeRequirement::NonElevatedHypervisorControl
        );
        let operation_resume =
            Cli::try_parse_from(["winbranch", "operation", "resume", "op-123"]).unwrap();
        assert!(command_uses_hypervisor(&operation_resume.command));
        assert_eq!(
            privilege_requirement(&operation_resume.command),
            PrivilegeRequirement::NonElevatedHypervisorControl
        );

        for arguments in [
            vec!["winbranch", "snapshot", "protect", "snapshot-1"],
            vec!["winbranch", "snapshot", "protections", "snapshot-1"],
            vec![
                "winbranch",
                "snapshot",
                "unprotect",
                "snapshot-1",
                "--dry-run",
            ],
            vec![
                "winbranch",
                "snapshot",
                "backup",
                "unbind",
                "snapshot-backup-1",
                "--dry-run",
            ],
        ] {
            let parsed = Cli::try_parse_from(arguments).unwrap();
            assert!(!command_uses_hypervisor(&parsed.command));
            assert_eq!(
                privilege_requirement(&parsed.command),
                PrivilegeRequirement::Any
            );
        }

        for command in ["enable", "disable", "status"] {
            let parsed = Cli::try_parse_from(["winbranch", "debug", command]).unwrap();
            assert!(command_uses_hypervisor(&parsed.command));
            assert_eq!(
                privilege_requirement(&parsed.command),
                PrivilegeRequirement::NonElevatedHypervisorControl
            );
        }

        let debugger_start = Cli::try_parse_from(["winbranch", "debug", "start"]).unwrap();
        assert!(!command_uses_hypervisor(&debugger_start.command));
        assert_eq!(
            privilege_requirement(&debugger_start.command),
            PrivilegeRequirement::Any
        );
        let rejection = reject_host_debugger_process_control("lab", Some("branch-1"))
            .unwrap_err()
            .to_string();
        assert!(rejection.contains("HOST_DEBUGGER_EXTERNAL"));
        assert!(rejection.contains("debug connection --branch branch-1 --project lab"));

        let connection = Cli::try_parse_from(["winbranch", "debug", "connection"]).unwrap();
        assert_eq!(
            privilege_requirement(&connection.command),
            PrivilegeRequirement::Any
        );
        let kb_select = Cli::try_parse_from([
            "winbranch",
            "kb",
            "select",
            "--branch",
            "branch-1",
            "--guid",
            "7dfdd366-8a81-486b-9775-b2a119f40cd9",
        ])
        .unwrap();
        assert!(!command_uses_hypervisor(&kb_select.command));
        assert_eq!(
            privilege_requirement(&kb_select.command),
            PrivilegeRequirement::Any
        );
        assert!(Cli::try_parse_from(["winbranch", "debug", "kdnet", "status"]).is_err());
        assert!(Cli::try_parse_from(["winbranch", "host-network", "create"]).is_err());
    }
    #[test]
    fn windows_sid_and_integrity_output_is_parsed_without_localized_labels() {
        let user = r#""DESKTOP\\operator","S-1-5-21-1000-1001""#;
        assert_eq!(
            extract_sid(user, "S-1-5-").as_deref(),
            Some("S-1-5-21-1000-1001")
        );
        let groups = concat!(
            r#""Mandatory Label\\Medium Mandatory Level","Label","S-1-16-8192","""#,
            "\r\n",
            r#""BUILTIN\\Users","Alias","S-1-5-32-545","""#
        );
        assert_eq!(extract_integrity_rid(groups), Some(0x2000));
    }

    #[test]
    fn privilege_enforcement_rejects_cross_integrity_vbox_control_only() {
        let normal = HostProcessContext {
            username: "DESKTOP\\operator".to_owned(),
            user_sid: "S-1-5-21-1000".to_owned(),
            integrity_level: "medium".to_owned(),
            integrity_rid: 0x2000,
            elevated: false,
            process_started_at: 1,
        };
        let elevated = HostProcessContext {
            integrity_level: "high".to_owned(),
            integrity_rid: 0x3000,
            elevated: true,
            ..normal.clone()
        };
        let branch_start = Cli::try_parse_from(["winbranch", "branch", "start"]).unwrap();
        assert!(enforce_privilege_boundary(&branch_start.command, &normal).is_ok());
        assert!(enforce_privilege_boundary(&branch_start.command, &elevated).is_err());
        let debugger_start = Cli::try_parse_from(["winbranch", "debug", "start"]).unwrap();
        assert!(enforce_privilege_boundary(&debugger_start.command, &normal).is_ok());
        assert!(enforce_privilege_boundary(&debugger_start.command, &elevated).is_ok());
        assert!(
            reject_host_debugger_process_control("lab", Some("branch"))
                .unwrap_err()
                .to_string()
                .contains("HOST_DEBUGGER_EXTERNAL")
        );
        assert!(Cli::try_parse_from(["winbranch", "host-network", "cleanup"]).is_err());
    }

    #[cfg(windows)]
    fn run_forced_process_owner_child(database: &std::ffi::OsStr) -> ! {
        let store = StateStore::open(Path::new(&database)).expect("open child state database");
        let request = json!({"test":"forced-process-kill"});
        let operation = store
            .begin_operation(
                NewOperation {
                    project_id: "process-kill",
                    branch_id: Some("branch"),
                    operation: "branch.resume",
                    request: &request,
                    previous_lifecycle: Some("FAILED"),
                    checkpoint: "child_owner_started",
                    owner_pid: std::process::id(),
                    owner_process_started_at: Some(
                        current_process_started_at().expect("read child process creation time"),
                    ),
                    owner_user_sid: Some("S-1-5-21-process-kill-test"),
                    safe_state: "CHECK_STATUS_BEFORE_RETRY",
                    cancellable: true,
                },
                &["project/process-kill/branch/branch".to_owned()],
            )
            .expect("child acquires persistent operation and lock");
        loop {
            std::thread::sleep(std::time::Duration::from_millis(50));
            store
                .heartbeat_operation(&operation.operation_id, Some("child_owner_heartbeat"))
                .expect("child operation remains active");
        }
    }

    #[cfg(windows)]
    #[test]
    fn forced_external_process_kill_is_recovered_only_after_owner_exit() {
        if let Some(database) = std::env::var_os("WINBRANCH_TEST_PROCESS_KILL_DB") {
            run_forced_process_owner_child(&database);
        }
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("state.db");
        drop(StateStore::open(&database).expect("initialize process-kill state database"));
        let child = ProcessCommand::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "tests::forced_external_process_kill_is_recovered_only_after_owner_exit",
                "--nocapture",
            ])
            .env("WINBRANCH_TEST_PROCESS_KILL_DB", &database)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn external operation owner test process");
        let child_pid = child.id();
        let mut child = KillOnDrop(Some(child));
        let store = StateStore::open(&database).expect("open parent state database");
        let operation_deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let operation = loop {
            if let Some(operation) = store
                .operations("process-kill", Some("branch"))
                .unwrap()
                .into_iter()
                .find(|operation| operation.owner_pid == Some(child_pid))
            {
                break operation;
            }
            assert!(
                child.child_mut().try_wait().unwrap().is_none(),
                "external owner exited before persisting its operation"
            );
            assert!(
                std::time::Instant::now() < operation_deadline,
                "timed out waiting for the child-owned operation"
            );
            std::thread::sleep(std::time::Duration::from_millis(25));
        };
        assert_eq!(operation.status, OperationStatus::Running);
        assert_eq!(operation.checkpoint, "child_owner_started");
        assert_eq!(operation.owner_pid, Some(child_pid));
        assert_eq!(
            store
                .operation_resource_locks(&operation.operation_id)
                .unwrap()
                .len(),
            1
        );

        let heartbeat_deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            let refreshed = store
                .operation(&operation.operation_id)
                .unwrap()
                .expect("child operation remains visible");
            if refreshed.heartbeat_at > operation.heartbeat_at
                && refreshed.checkpoint == "child_owner_heartbeat"
            {
                break;
            }
            assert!(
                std::time::Instant::now() < heartbeat_deadline,
                "timed out waiting for the child heartbeat"
            );
            std::thread::sleep(std::time::Duration::from_millis(25));
        }

        let context = HostProcessContext {
            username: "DESKTOP\\operator".to_owned(),
            user_sid: "S-1-5-21-process-kill-test".to_owned(),
            integrity_level: "medium".to_owned(),
            integrity_rid: 0x2000,
            elevated: false,
            process_started_at: current_process_started_at().unwrap(),
        };
        let live_error = recover_operation(
            &store,
            &operation.operation_id,
            &context,
            std::time::Duration::ZERO,
        )
        .unwrap_err()
        .to_string();
        assert!(live_error.contains("same live process"));
        assert_eq!(
            store
                .operation_resource_locks(&operation.operation_id)
                .unwrap()
                .len(),
            1
        );

        let exit_status = child.kill_and_wait();
        assert!(!exit_status.success());
        std::thread::sleep(std::time::Duration::from_millis(300));
        let recovered = recover_operation(
            &store,
            &operation.operation_id,
            &context,
            std::time::Duration::from_millis(200),
        )
        .expect("recover operation after the real owner process is terminated");
        assert_eq!(
            recovered
                .get("owner_process_probe")
                .and_then(|value| value.get("state"))
                .and_then(Value::as_str),
            Some("NOT_RUNNING")
        );
        let recovered_operation = store
            .operation(&operation.operation_id)
            .unwrap()
            .expect("recovered operation remains auditable");
        assert_eq!(recovered_operation.status, OperationStatus::Interrupted);
        assert_eq!(recovered_operation.safe_state, "CHECK_STATUS_BEFORE_RETRY");
        assert!(
            store
                .operation_resource_locks(&operation.operation_id)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn recovery_refuses_the_same_live_process_and_releases_a_verified_dead_owner() {
        let store = StateStore::open_memory().unwrap();
        let current_started_at = current_process_started_at().unwrap();
        let context = HostProcessContext {
            username: "DESKTOP\\operator".to_owned(),
            user_sid: "S-1-5-21-1000".to_owned(),
            integrity_level: "medium".to_owned(),
            integrity_rid: 0x2000,
            elevated: false,
            process_started_at: current_started_at,
        };
        let request = json!({});
        let live = store
            .begin_operation(
                NewOperation {
                    project_id: "lab",
                    branch_id: Some("live"),
                    operation: "branch.start",
                    request: &request,
                    previous_lifecycle: Some("READY"),
                    checkpoint: "accepted",
                    owner_pid: std::process::id(),
                    owner_process_started_at: Some(current_started_at),
                    owner_user_sid: Some(&context.user_sid),
                    safe_state: "NO_SIDE_EFFECTS_STARTED",
                    cancellable: true,
                },
                &["project/lab/branch/live".to_owned()],
            )
            .unwrap();
        let live_error = recover_operation(
            &store,
            &live.operation_id,
            &context,
            std::time::Duration::ZERO,
        )
        .unwrap_err()
        .to_string();
        assert!(live_error.contains("same live process"));
        store
            .interrupt_operation(&live.operation_id, "test cleanup", "TEST", &json!([]))
            .unwrap();

        let dead = store
            .begin_operation(
                NewOperation {
                    project_id: "lab",
                    branch_id: Some("dead"),
                    operation: "branch.stop",
                    request: &request,
                    previous_lifecycle: Some("READY"),
                    checkpoint: "accepted",
                    owner_pid: u32::MAX,
                    owner_process_started_at: Some(1),
                    owner_user_sid: Some(&context.user_sid),
                    safe_state: "NO_SIDE_EFFECTS_STARTED",
                    cancellable: true,
                },
                &["project/lab/branch/dead".to_owned()],
            )
            .unwrap();
        let recovered = recover_operation(
            &store,
            &dead.operation_id,
            &context,
            std::time::Duration::ZERO,
        )
        .unwrap();
        assert_eq!(
            recovered
                .get("operation")
                .and_then(|value| value.get("status"))
                .and_then(Value::as_str),
            Some("INTERRUPTED")
        );
        assert!(
            store
                .operation_resource_locks(&dead.operation_id)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn first_ctrl_c_requests_persisted_cancellation_and_second_is_not_consumed() {
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("state.db");
        let store = StateStore::open(&database).unwrap();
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
                    owner_process_started_at: Some(current_process_started_at().unwrap()),
                    owner_user_sid: Some("S-1-5-21-test"),
                    safe_state: "NO_SIDE_EFFECTS_STARTED",
                    cancellable: true,
                },
                &["project/lab/branch/branch".to_owned()],
            )
            .unwrap();
        CTRL_C_COUNT.store(0, Ordering::SeqCst);
        let mut relay =
            CtrlCCancelRelay::spawn(test_application(database), operation.operation_id.clone())
                .unwrap();
        // Calling the static handler directly verifies its lock-free policy
        // without sending a real console event to the test harness.
        assert_eq!(unsafe { console_ctrl_handler(CTRL_C_EVENT) }, 1);
        std::thread::sleep(std::time::Duration::from_millis(400));
        relay.stop();
        assert_eq!(
            store
                .operation(&operation.operation_id)
                .unwrap()
                .unwrap()
                .status,
            OperationStatus::CancelRequested
        );
        assert_eq!(unsafe { console_ctrl_handler(CTRL_C_EVENT) }, 0);
        store
            .interrupt_operation(
                &operation.operation_id,
                "test cancellation",
                "TEST",
                &json!([]),
            )
            .unwrap();
        CTRL_C_COUNT.store(0, Ordering::SeqCst);
    }

    #[test]
    fn explicit_mode_disables_branch_cursor_fallback() {
        let store = StateStore::open_memory().unwrap();
        let missing = Cli::try_parse_from([
            "winbranch",
            "snapshot",
            "current",
            "--explicit",
            "--project",
            "lab",
        ])
        .unwrap();
        let error = resolve_target_selection(
            &missing.command,
            missing.project.as_deref(),
            missing.explicit,
            &store,
            Some("lab"),
        )
        .unwrap_err();
        assert!(format!("{error:#}").contains("--explicit requires --branch BRANCH_ID"));

        let explicit = Cli::try_parse_from([
            "winbranch",
            "snapshot",
            "current",
            "--branch",
            "branch-a",
            "--explicit",
            "--project",
            "lab",
        ])
        .unwrap();
        let target = resolve_target_selection(
            &explicit.command,
            explicit.project.as_deref(),
            explicit.explicit,
            &store,
            Some("lab"),
        )
        .unwrap();
        assert_eq!(target.branch_id.as_deref(), Some("branch-a"));
        assert_eq!(target.branch_source, Some("argument"));
    }

    #[test]
    fn runtime_error_catalog_has_stable_codes_actions_and_exit_classes() {
        assert_eq!(
            machine_error_code(
                "restore failed: MATERIALIZATION_PENDING: verify the current materialization"
            )
            .as_deref(),
            Some("MATERIALIZATION_PENDING")
        );
        let target = TargetSelection {
            project_id: Some("lab".to_owned()),
            project_source: "argument",
            branch_id: Some("branch-a".to_owned()),
            branch_source: Some("argument"),
        };
        let actions = cli_error_next_actions(
            "MATERIALIZATION_PENDING",
            "MATERIALIZATION_PENDING",
            Some("op-1"),
            Some(&target),
        );
        assert!(
            actions
                .contains(&"winbranch snapshot verify --branch branch-a --project lab".to_owned())
        );
        let test_actions = cli_error_next_actions(
            "CLEANUP_REQUIRED",
            "CLEANUP_REQUIRED: run=run-1 disposable_branch=test-1 result=C:\\results\\run-1.json recovery=destroy-then-test-recover",
            Some("op-test"),
            Some(&target),
        );
        assert!(
            test_actions
                .contains(&"winbranch snapshot test-recover run-1 --project lab".to_owned())
        );
        let overwrite_actions = cli_error_next_actions(
            "FILE_OVERWRITE_PLAN_REQUIRES_RUNNING",
            "FILE_OVERWRITE_PLAN_REQUIRES_RUNNING",
            None,
            Some(&target),
        );
        assert!(
            overwrite_actions
                .contains(&"winbranch branch start --branch branch-a --project lab".to_owned())
        );
        let protected_actions = cli_error_next_actions(
            "SNAPSHOT_DELETE_PROTECTED",
            "SNAPSHOT_DELETE_PROTECTED: protected by [\"BACKUP_REQUIRED:snapshot-backup-1\"]",
            None,
            Some(&target),
        );
        assert!(
            protected_actions.contains(
                &"winbranch snapshot backup unbind snapshot-backup-1 --dry-run --project lab"
                    .to_owned()
            )
        );
        let external_debugger_actions = cli_error_next_actions(
            "HOST_DEBUGGER_EXTERNAL",
            "HOST_DEBUGGER_EXTERNAL",
            None,
            Some(&target),
        );
        assert!(
            external_debugger_actions
                .contains(&"winbranch debug connection --branch branch-a --project lab".to_owned())
        );
        let details = cli_error_details(
            "CLEANUP_REQUIRED: run=run-1 disposable_branch=test-1 disposable_status=DESTROYED result=C:\\results\\run-1.json recovery=none",
        );
        assert_eq!(details.get("run").map(String::as_str), Some("run-1"));
        assert_eq!(details.get("recovery").map(String::as_str), Some("none"));
        assert_eq!(error_catalog("BUSY").0, "busy");
        assert_eq!(error_catalog("RESULT_EXPORT_REQUIRED").0, "user-action");
        assert_eq!(error_catalog("SECRET_REDIRECT_BLOCKED").0, "user-action");
        assert_eq!(error_catalog("HOST_DEBUGGER_EXTERNAL").0, "user-action");
        let envelope = CliErrorEnvelope {
            schema_version: 1,
            kind: "winbranch_error",
            code: "USAGE_ERROR".to_owned(),
            category: "usage",
            locale: "en",
            message_key: "error.usage_error".to_owned(),
            message: "bad argument".to_owned(),
            technical_message: "bad argument".to_owned(),
            retryable: false,
            safe_state: "NO_SIDE_EFFECTS_STARTED",
            operation_id: None,
            target: None,
            details: BTreeMap::new(),
            next_actions: Vec::new(),
        };
        assert_eq!(cli_error_exit_code(&envelope), 2);
    }

    #[test]
    fn artifact_history_and_sensitive_credential_commands_parse() {
        let list =
            Cli::try_parse_from(["winbranch", "artifact", "list", "--branch", "branch-a"]).unwrap();
        assert!(matches!(
            list.command,
            Command::Artifact {
                command: ArtifactCommand::List { .. }
            }
        ));
        let prune = Cli::try_parse_from([
            "winbranch",
            "artifact",
            "prune",
            "--branch",
            "branch-a",
            "--dry-run",
        ])
        .unwrap();
        assert!(matches!(
            prune.command,
            Command::Artifact {
                command: ArtifactCommand::Prune { dry_run: true, .. }
            }
        ));
        assert!(
            Cli::try_parse_from([
                "winbranch",
                "artifact",
                "prune",
                "--dry-run",
                "--confirm-plan",
                "hash",
            ])
            .is_err()
        );
        let history = Cli::try_parse_from(["winbranch", "branch", "history", "branch-a"]).unwrap();
        assert!(matches!(
            history.command,
            Command::Branch {
                command: BranchCommand::History { .. }
            }
        ));
        let reveal = Cli::try_parse_from([
            "winbranch",
            "credential",
            "reveal",
            "guest",
            "--allow-redirect",
        ])
        .unwrap();
        assert!(matches!(
            reveal.command,
            Command::Credential {
                command: CredentialCommand::Reveal {
                    allow_redirect: true,
                    ..
                }
            }
        ));
        assert!(ensure_secret_output_allowed(true).is_ok());
    }

    #[test]
    fn non_snapshot_help_exposes_effects_recovery_and_sensitive_output_boundaries() {
        use clap::CommandFactory;

        let mut root = Cli::command();
        let root_help = root.render_long_help().to_string();
        assert!(root_help.contains("Explore, verify, export, and safely prune"));
        assert!(root_help.contains("global guest-administrator credential"));
        assert!(root_help.contains("immutable instance"));

        let artifact_command = Cli::command().find_subcommand("artifact").unwrap().clone();
        let artifact = artifact_command.clone().render_long_help().to_string();
        assert!(artifact.contains("unindexed `.partial` files older than one hour"));
        let prune = artifact_command
            .find_subcommand("prune")
            .unwrap()
            .clone()
            .render_long_help()
            .to_string();
        assert!(prune.contains("fingerprint-bound plan hash"));

        let credential = Cli::command()
            .find_subcommand("credential")
            .unwrap()
            .clone()
            .render_long_help()
            .to_string();
        assert!(credential.contains("reveal"));
        assert!(credential.contains("without revealing the password"));
        assert!(!credential.contains("show"));
    }

    #[test]
    fn artifact_and_history_human_renderers_keep_provenance_visible() {
        let catalog = json!({
            "schema_version":1,
            "manifest_schema_version":1,
            "project":"lab",
            "branch_id":"branch-a",
            "instances":[{"branch_instance_id":"instance-1"}],
            "legacy_unscoped_count":1,
            "artifacts":[{
                "record":{
                    "artifact_id":"artifact-1",
                    "branch_instance_id":"instance-1",
                    "relative_path":"system/inventory.json",
                    "legacy_unscoped":false
                },
                "file_present":true
            }]
        });
        let summary = artifact_human_summary(catalog.as_object().unwrap()).unwrap();
        assert!(summary.contains("Artifact catalog"));
        assert!(summary.contains("artifact-1"));
        assert!(summary.contains("instance=instance-1"));

        let history = json!({
            "schema_version":1,
            "project":"lab",
            "branch_id":"branch-a",
            "instances":[{
                "instance":{
                    "branch_instance_id":"instance-old",
                    "status":"DESTROYED",
                    "vm_uuid":"vm-old",
                    "created_at":"2026-01-01T00:00:00Z",
                    "destroyed_at":"2026-02-01T00:00:00Z"
                },
                "audit":{
                    "snapshot_record_count":2,
                    "materialization_count":3,
                    "artifact_count":4
                }
            }]
        });
        let summary = artifact_human_summary(history.as_object().unwrap()).unwrap();
        assert!(summary.contains("Branch instance history"));
        assert!(summary.contains("DESTROYED"));
        assert!(summary.contains("snapshots=2 materializations=3 artifacts=4"));
    }

    #[test]
    fn long_term_ux_command_surface_and_global_output_modes_parse() {
        for arguments in [
            vec!["winbranch", "doctor"],
            vec!["winbranch", "project", "list"],
            vec!["winbranch", "project", "current"],
            vec!["winbranch", "project", "use", "lab"],
            vec!["winbranch", "debug", "prepare", "--branch", "branch"],
            vec![
                "winbranch",
                "debug",
                "guest",
                "enable",
                "--branch",
                "branch",
            ],
            vec![
                "winbranch",
                "debug",
                "guest",
                "status",
                "--branch",
                "branch",
            ],
            vec!["winbranch", "debug", "connection", "--branch", "branch"],
            vec![
                "winbranch",
                "branch",
                "abandon",
                "branch",
                "--policy",
                "archive",
                "--reason",
                "operator-request",
                "--dry-run",
            ],
            vec!["winbranch", "base", "destroy", "base", "--dry-run"],
            vec![
                "winbranch",
                "branch",
                "stop",
                "--branch",
                "branch",
                "--force",
                "--dry-run",
            ],
            vec![
                "winbranch",
                "file",
                "put",
                "source.txt",
                "destination.txt",
                "--overwrite",
                "--dry-run",
            ],
            vec![
                "winbranch",
                "project",
                "list",
                "--verbose",
                "--events",
                "jsonl",
                "--locale",
                "ko",
            ],
        ] {
            Cli::try_parse_from(arguments).unwrap();
        }
        assert!(
            Cli::try_parse_from(["winbranch", "project", "list", "--json", "--verbose"]).is_err()
        );
    }

    #[test]
    fn external_debugger_guidance_is_copyable_and_legacy_process_commands_are_rejected() {
        let response = json!({
            "project":"lab",
            "branch_id":"branch-1",
            "named_pipe":r"\\.\pipe\branch-1-kd",
            "manual_host_command":r#"windbg.exe -k "com:pipe,port=\\.\pipe\branch-1-kd,baud=115200,resets=0,reconnect""#,
            "manual_kd_command":r#"kd.exe -k "com:pipe,port=\\.\pipe\branch-1-kd,baud=115200,resets=0,reconnect""#,
            "host_debugger_management":"EXTERNAL_USER_MANAGED",
            "ready_to_connect":false,
            "next_actions":["winbranch debug guest enable --branch branch-1 --project lab"],
            "warning":"WinBranch never launches, inspects, or stops the host debugger."
        });
        let summary = human_summary(&response).expect("connection human summary");
        assert!(summary.contains("WinBranch does not launch it"));
        assert!(summary.contains("WinDbg: windbg.exe -k"));
        assert!(summary.contains("KD: kd.exe -k"));
        assert!(summary.contains("EXTERNAL_USER_MANAGED"));
        assert!(summary.contains("Ready to connect: NO"));
        assert!(summary.contains("debug guest enable --branch branch-1 --project lab"));

        for arguments in [
            ["winbranch", "debug", "start"].as_slice(),
            ["winbranch", "debug", "stop"].as_slice(),
            ["winbranch", "debug", "host", "start"].as_slice(),
            ["winbranch", "debug", "host", "stop"].as_slice(),
            ["winbranch", "debug", "host", "status"].as_slice(),
        ] {
            let parsed = Cli::try_parse_from(arguments).expect("legacy command remains parseable");
            assert_eq!(
                privilege_requirement(&parsed.command),
                PrivilegeRequirement::Any
            );
            assert!(!command_uses_hypervisor(&parsed.command));
        }
        let error = reject_host_debugger_process_control("lab", Some("branch-1"))
            .unwrap_err()
            .to_string();
        assert!(error.contains("HOST_DEBUGGER_EXTERNAL"));
        assert!(error.contains("debug connection --branch branch-1 --project lab"));
    }

    #[test]
    fn every_visible_leaf_help_is_renderable_and_descriptive() {
        use clap::CommandFactory;

        fn visit(
            command: &clap::Command,
            path: &str,
            leaves: &mut Vec<String>,
            missing_purpose: &mut Vec<String>,
            missing_argument_help: &mut Vec<String>,
        ) {
            let visible = command
                .get_subcommands()
                .filter(|subcommand| !subcommand.is_hide_set())
                .collect::<Vec<_>>();
            if visible.is_empty() {
                let mut rendered = command.clone();
                let help = rendered.render_long_help().to_string();
                assert!(help.contains("Usage:"), "leaf help omitted Usage: {path}");
                if command.get_about().is_none() {
                    missing_purpose.push(path.to_owned());
                }
                for argument in command
                    .get_arguments()
                    .filter(|argument| !argument.is_hide_set())
                {
                    if argument.get_help().is_none() {
                        missing_argument_help.push(format!("{path}:{}", argument.get_id()));
                    }
                }
                leaves.push(path.to_owned());
                return;
            }
            for child in visible {
                visit(
                    child,
                    &format!("{path} {}", child.get_name()),
                    leaves,
                    missing_purpose,
                    missing_argument_help,
                );
            }
        }

        let root = Cli::command();
        let mut leaves = Vec::new();
        let mut missing_purpose = Vec::new();
        let mut missing_argument_help = Vec::new();
        visit(
            &root,
            "winbranch",
            &mut leaves,
            &mut missing_purpose,
            &mut missing_argument_help,
        );
        assert!(
            missing_purpose.is_empty(),
            "leaf help omitted purpose: {}",
            missing_purpose.join(", ")
        );
        assert!(
            missing_argument_help.is_empty(),
            "leaf arguments omitted help: {}",
            missing_argument_help.join(", ")
        );
        assert!(
            leaves.len() >= 70,
            "unexpectedly small leaf surface: {}",
            leaves.len()
        );
        for required in [
            "winbranch doctor",
            "winbranch project use",
            "winbranch branch abandon",
            "winbranch debug prepare",
            "winbranch debug guest enable",
            "winbranch debug connection",
            "winbranch artifact prune",
            "winbranch snapshot backup verify",
            "winbranch snapshot backup unbind",
        ] {
            assert!(
                leaves.iter().any(|leaf| leaf == required),
                "missing help leaf {required}"
            );
        }
    }

    #[test]
    fn public_markdown_winbranch_examples_match_the_parser() {
        let workspace = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        let mut parsed = 0_usize;
        for relative in ["README.md", "docs/USAGE.md", "docs/TESTING.md"] {
            let text = std::fs::read_to_string(workspace.join(relative)).unwrap();
            for command in markdown_winbranch_commands(&text) {
                let normalized = normalize_documented_command(&command);
                let arguments = split_documented_command(&normalized);
                if let Err(error) = Cli::try_parse_from(arguments) {
                    assert!(
                        matches!(
                            error.kind(),
                            clap::error::ErrorKind::DisplayHelp
                                | clap::error::ErrorKind::DisplayVersion
                        ),
                        "{relative}: {command}\n{error}"
                    );
                }
                parsed += 1;
            }
        }
        assert!(
            parsed >= 40,
            "too few documented commands were validated: {parsed}"
        );
    }

    #[test]
    fn documented_user_journey_matrix_remains_in_the_release_gate() {
        let workspace = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        let plan = std::fs::read_to_string(workspace.join("docs/TESTING.md")).unwrap();
        for journey in [
            "첫 실행",
            "branch 선택",
            "base/branch 생성",
            "KB 조치",
            "snapshot 조회",
            "snapshot create",
            "checkout",
            "verify",
            "branch clone",
            "snapshot delete",
            "snapshot protect",
            "snapshot test",
            "backup",
            "external mutation",
            "debug",
            "artifact",
            "자동화",
        ] {
            assert!(
                plan.lines()
                    .any(|line| line.starts_with(&format!("| {journey} |"))),
                "UX release journey matrix omitted {journey}"
            );
        }
        assert!(plan.contains("cargo test --workspace --all-targets"));
        assert!(plan.contains("## 5. Snapshot 실제 인수 절차"));
    }

    #[test]
    fn documentation_has_one_usage_implementation_and_testing_source() {
        let workspace = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        let mut markdown = std::fs::read_dir(workspace.join("docs"))
            .unwrap()
            .filter_map(Result::ok)
            .filter_map(|entry| {
                let path = entry.path();
                (path.extension().and_then(|value| value.to_str()) == Some("md"))
                    .then(|| entry.file_name().to_string_lossy().into_owned())
            })
            .collect::<Vec<_>>();
        markdown.sort();
        assert_eq!(
            markdown,
            vec!["IMPLEMENTATION.md", "TESTING.md", "USAGE.md"]
        );

        let readme = std::fs::read_to_string(workspace.join("README.md")).unwrap();
        assert!(
            readme.lines().count() <= 40,
            "README must remain introductory"
        );
        for link in ["docs/USAGE.md", "docs/IMPLEMENTATION.md", "docs/TESTING.md"] {
            assert!(readme.contains(link), "README omitted {link}");
        }
        for detailed_heading in [
            "## 빌드와 검증",
            "## 공통 옵션",
            "## Branch snapshot",
            "## 삭제와 정리",
        ] {
            assert!(
                !readme.contains(detailed_heading),
                "README regained detailed content: {detailed_heading}"
            );
        }
    }

    #[test]
    fn kb_manual_decision_documentation_explains_resume_mutation() {
        let workspace = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        let usage = std::fs::read_to_string(workspace.join("docs/USAGE.md")).unwrap();
        for required in [
            "`branch resume`은 read-only 명령이 아니라 cancellable `branch.resume` mutation이다",
            "`selection_source=user_approval`",
            "정확히 하나의 MSU를 다운로드",
            "SHA-256을 확인한 뒤 설치",
            "HotFix/package 증거",
            "fingerprint가 달라지면 기존 select/reject 결정은 사용하지 않는다",
            "main KB 선택 결정을 적용하기 전에 prerequisite",
            "요청한 main KB package",
        ] {
            assert!(
                usage.contains(required),
                "KB decision/resume documentation omitted: {required}"
            );
        }
    }

    #[test]
    fn backup_documentation_separates_policy_release_and_owned_resource_delete() {
        let workspace = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        let usage = std::fs::read_to_string(workspace.join("docs/USAGE.md")).unwrap();
        for required in [
            "snapshot backup unbind <backup-id>",
            "`snapshot-backup-unbind-v1` plan hash",
            "정확히 일치하는 `BACKUP_REQUIRED:<backup-id>` 한 건만 CAS로 제거",
            "backup record·사용자가 선택한 backup 경로의 파일·source snapshot을 삭제하지 않는다",
            "별도 snapshot delete plan이 source snapshot medium 회수를 담당",
            "snapshot backup delete <backup-id>",
            "`snapshot-backup-delete-v1` plan hash",
            "생성 operation 전용 `winbranch-backups/<operation-id>` 경로",
            "backup row에 `deleted_at`, delete operation/receipt를 tombstone으로 남긴다",
        ] {
            assert!(
                usage.contains(required),
                "backup unbind/delete documentation omitted: {required}"
            );
        }
    }

    #[test]
    fn read_semantics_distinguish_state_probe_refresh_and_mutation() {
        let cases = [
            (vec!["winbranch", "project", "list"], "pure-state-read"),
            (
                vec!["winbranch", "debug", "connection", "--branch", "branch"],
                "pure-state-read",
            ),
            (vec!["winbranch", "branch", "resume", "branch"], "mutation"),
            (
                vec!["winbranch", "artifact", "verify", "artifact-1"],
                "live-probe-no-persist",
            ),
            (
                vec!["winbranch", "branch", "identity", "--branch", "branch"],
                "refresh-and-persist",
            ),
            (
                vec!["winbranch", "snapshot", "reconcile", "--branch", "branch"],
                "refresh-and-persist",
            ),
            (vec!["winbranch", "operation", "cancel", "op-1"], "mutation"),
            (vec!["winbranch", "operation", "resume", "op-1"], "mutation"),
            (
                vec![
                    "winbranch",
                    "snapshot",
                    "backup",
                    "unbind",
                    "backup-1",
                    "--dry-run",
                ],
                "live-probe-no-persist",
            ),
            (
                vec![
                    "winbranch",
                    "snapshot",
                    "backup",
                    "unbind",
                    "backup-1",
                    "--confirm-plan",
                    "hash",
                ],
                "mutation",
            ),
            (
                vec![
                    "winbranch",
                    "file",
                    "put",
                    "source.bin",
                    "destination.bin",
                    "--overwrite",
                    "--dry-run",
                    "--branch",
                    "branch",
                ],
                "live-probe-no-persist",
            ),
        ];
        for (arguments, expected) in cases {
            let cli = Cli::try_parse_from(arguments).unwrap();
            assert_eq!(command_read_semantics(&cli.command), expected);
        }
    }

    #[test]
    fn host_overwrite_evidence_binds_file_and_directory_content() {
        let temporary = tempfile::tempdir().unwrap();
        let file = temporary.path().join("sample.bin");
        std::fs::write(&file, b"before").unwrap();
        let before = filesystem_path_evidence(&file).unwrap();
        assert_eq!(before["sha256"].as_str().unwrap().len(), 64);
        std::fs::write(&file, b"after").unwrap();
        let after = filesystem_path_evidence(&file).unwrap();
        assert_ne!(before["sha256"], after["sha256"]);

        let directory = temporary.path().join("tree");
        std::fs::create_dir_all(directory.join("nested")).unwrap();
        std::fs::write(directory.join("nested").join("one.txt"), b"one").unwrap();
        let tree = filesystem_path_evidence(&directory).unwrap();
        assert_eq!(tree["kind"], "directory");
        assert!(
            tree["files"]
                .as_array()
                .is_some_and(|files| files.iter().any(|entry| entry["relative_path"]
                    == "nested/one.txt"
                    && entry["sha256"]
                        .as_str()
                        .is_some_and(|hash| hash.len() == 64)))
        );
        assert_eq!(
            guest_destination_evidence_paths("reports", &tree).unwrap(),
            vec!["reports/nested/one.txt"]
        );
    }

    #[test]
    fn operation_stage_names_are_stable_and_actionable() {
        assert_eq!(
            operation_stage_value("accepted", "RUNNING")["name"],
            "Accepted"
        );
        assert_eq!(
            operation_stage_value("snapshot_checkout_requested", "RUNNING")["name"],
            "Applying owned resource change"
        );
        assert_eq!(
            operation_stage_value("receipt_committed", "SUCCEEDED")["name"],
            "Terminal"
        );
        for checkpoint in ["accepted", "plan_verified", "guest_identity_verified"] {
            assert!(
                !operation_stage_value(checkpoint, "RUNNING")["expected_next"]
                    .as_str()
                    .unwrap()
                    .is_empty()
            );
        }
    }

    #[test]
    fn public_help_manifest_matches_the_reviewed_golden() {
        use clap::CommandFactory;

        fn visit(command: &clap::Command, path: &str, manifest: &mut Vec<Value>) {
            if command.is_hide_set() {
                return;
            }
            manifest.push(json!({
                "path":path,
                "about":command.get_about().map(ToString::to_string),
                "arguments":command
                    .get_arguments()
                    .filter(|argument| !argument.is_hide_set())
                    .map(|argument| json!({
                        "id":argument.get_id().to_string(),
                        "help":argument.get_help().map(ToString::to_string),
                        "default_values":argument
                            .get_default_values()
                            .iter()
                            .map(|value| value.to_string_lossy().to_string())
                            .collect::<Vec<_>>(),
                    }))
                    .collect::<Vec<_>>(),
            }));
            for child in command
                .get_subcommands()
                .filter(|child| !child.is_hide_set())
            {
                visit(child, &format!("{path} {}", child.get_name()), manifest);
            }
        }

        let mut manifest = Vec::new();
        visit(&Cli::command(), "winbranch", &mut manifest);
        assert_eq!(
            content_hash(&manifest).unwrap(),
            "697de6320729a011f7b7fec1734bb52f6913530e18f76adf478fced5ed4c6ab6",
            "review public command/argument/help drift and update this golden only with the docs"
        );
    }

    fn markdown_winbranch_commands(text: &str) -> Vec<String> {
        let mut fenced = false;
        let mut eligible = false;
        let mut pending = String::new();
        let mut commands = Vec::new();
        for line in text.lines() {
            let trimmed = line.trim();
            if let Some(language) = trimmed.strip_prefix("```") {
                if fenced {
                    fenced = false;
                    eligible = false;
                    pending.clear();
                } else {
                    fenced = true;
                    eligible =
                        matches!(language.trim(), "powershell" | "text" | "shell" | "console");
                }
                continue;
            }
            if !fenced || !eligible || trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let normalized_line = if pending.is_empty() {
                let documented_command = trimmed.starts_with("winbranch ")
                    && trimmed
                        .split_whitespace()
                        .nth(1)
                        .is_some_and(|name| name == name.to_ascii_lowercase());
                if documented_command {
                    trimmed.to_owned()
                } else if let Some(arguments) = trimmed.strip_prefix("& $wb ") {
                    format!("winbranch {arguments}")
                } else {
                    continue;
                }
            } else {
                trimmed.to_owned()
            };
            let continued = normalized_line.ends_with('`');
            let segment = normalized_line.trim_end_matches('`').trim();
            if !pending.is_empty() {
                pending.push(' ');
            }
            pending.push_str(segment);
            if !continued {
                if !pending.contains('|') && !pending.contains("...") {
                    commands.push(std::mem::take(&mut pending));
                } else {
                    pending.clear();
                }
            }
        }
        commands
    }

    fn normalize_documented_command(command: &str) -> String {
        let mut normalized = command.to_owned();
        while let Some(start) = normalized.find('<') {
            let Some(relative_end) = normalized[start..].find('>') else {
                break;
            };
            let end = start + relative_end;
            let label = normalized[start + 1..end].to_ascii_lowercase();
            let replacement = if label.contains("guid") {
                "7dfdd366-8a81-486b-9775-b2a119f40cd9"
            } else if label.contains("hash") {
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            } else if label.contains("project") {
                "lab"
            } else if label.contains("branch") || label == "source" || label == "target" {
                "branch"
            } else if label.contains("operation") {
                "op-1"
            } else if label.contains("run") {
                "run-1"
            } else if label.contains("backup") {
                "backup-1"
            } else if label.contains("artifact") {
                "artifact-1"
            } else {
                "example"
            };
            normalized.replace_range(start..=end, replacement);
        }
        normalized
    }

    fn split_documented_command(command: &str) -> Vec<String> {
        let mut values = Vec::new();
        let mut current = String::new();
        let mut quote = None;
        for character in command.chars() {
            match (quote, character) {
                (Some(active), value) if value == active => quote = None,
                (None, '\'' | '"') => quote = Some(character),
                (None, value) if value.is_whitespace() => {
                    if !current.is_empty() {
                        values.push(std::mem::take(&mut current));
                    }
                }
                _ => current.push(character),
            }
        }
        if !current.is_empty() {
            values.push(current);
        }
        values
    }
}
