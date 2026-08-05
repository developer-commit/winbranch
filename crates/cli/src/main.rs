use anyhow::{Context, Result, bail};
use chrono::Utc;
use clap::{Parser, Subcommand, ValueEnum};
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    collections::HashSet,
    env,
    path::{Path, PathBuf},
    process::Command as ProcessCommand,
    sync::{
        atomic::{AtomicBool, AtomicU32, Ordering},
        mpsc::{self, RecvTimeoutError, Sender},
    },
    thread::JoinHandle,
};
use winbranch_domain::content_hash;
use winbranch_hypervisor::BranchCloneMode;
use winbranch_orchestrator::NativeOrchestrator;
use winbranch_state::{NewOperation, OperationStatus, StateStore};
use windows_sys::Win32::{
    Foundation::{
        CloseHandle, ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER, FILETIME, GetLastError,
    },
    System::Console::{CTRL_BREAK_EVENT, CTRL_C_EVENT, SetConsoleCtrlHandler},
    System::Threading::{GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION},
};

static JSON_OUTPUT: AtomicBool = AtomicBool::new(false);
static CTRL_C_COUNT: AtomicU32 = AtomicU32::new(0);

#[derive(Debug, Parser)]
#[command(
    name = "winbranch",
    version,
    about = "Rust-native Windows VM branch orchestrator"
)]
struct Cli {
    /// Workspace root. This global option may appear before or after subcommands.
    #[arg(long, global = true, default_value = ".")]
    workspace: PathBuf,
    /// SQLite state path, relative to the workspace unless absolute.
    #[arg(long, global = true, default_value = "state/winbranch.db")]
    state_db: PathBuf,
    /// Project to operate on. In interactive mode it may be omitted when the
    /// state database contains exactly one project.
    #[arg(long, global = true, value_name = "PROJECT_ID")]
    project: Option<String>,
    /// Automation contract: disable project auto-selection and require
    /// --project on every project-scoped command.
    #[arg(long, global = true)]
    explicit: bool,
    /// Override the recipe's host-memory reserve. Without this option every
    /// VM start still enforces resources.min_host_free_after_start_mb.
    #[arg(
        long,
        global = true,
        value_name = "FREE_MIB",
        value_parser = clap::value_parser!(u64).range(1024..)
    )]
    safe: Option<u64>,
    /// Emit the complete stable machine-readable response instead of the
    /// concise human summary available for status/cursor commands.
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Show the current Windows token and WinBranch privilege boundaries.
    Privilege {
        #[command(subcommand)]
        command: PrivilegeCommand,
    },
    Credential {
        #[command(subcommand)]
        command: CredentialCommand,
    },
    Iso {
        #[command(subcommand)]
        command: IsoCommand,
    },
    Base {
        #[command(subcommand)]
        command: BaseCommand,
    },
    /// Inspect persistent host operations and their resource ownership.
    Operation {
        #[command(subcommand)]
        command: OperationCommand,
    },
    /// Inspect and resolve persisted Microsoft Catalog candidate decisions.
    Kb {
        #[command(subcommand)]
        command: KbCommand,
    },
    Branch {
        #[command(subcommand)]
        command: BranchCommand,
    },
    /// Manage the cold snapshot tree of a branch VM.
    Snapshot {
        #[command(subcommand)]
        command: SnapshotCommand,
    },
    Agent {
        #[command(subcommand)]
        command: AgentCommand,
    },
    Use {
        branch_id: String,
    },
    Current,
    Status {
        #[arg(long)]
        branch: Option<String>,
    },
    /// Configure and control classic WinDbg/KD over a VirtualBox serial named pipe.
    Debug {
        #[command(subcommand)]
        command: DebugCommand,
    },
    Driver {
        #[command(subcommand)]
        command: DriverCommand,
    },
    File {
        #[command(subcommand)]
        command: FileCommand,
    },
    Collect {
        #[arg(long)]
        branch: Option<String>,
    },
    /// Compatibility alias for `branch destroy`.
    Destroy {
        branch_id: String,
        #[arg(long, conflicts_with_all = ["dry_run", "confirm_plan"])]
        confirm: bool,
        #[arg(long, conflicts_with_all = ["confirm", "confirm_plan"])]
        dry_run: bool,
        #[arg(long, value_name = "HASH", conflicts_with_all = ["confirm", "dry_run"])]
        confirm_plan: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum PrivilegeCommand {
    Status,
}

#[derive(Debug, Subcommand)]
enum CredentialCommand {
    Set {
        credential_id: String,
        #[arg(long)]
        username: Option<String>,
    },
    Show {
        credential_id: String,
    },
}

#[derive(Debug, Subcommand)]
enum IsoCommand {
    Register { path: PathBuf },
    Scan,
    List,
    Inspect { iso_id: String },
}

#[derive(Debug, Subcommand)]
enum BaseCommand {
    Create {
        #[arg(long)]
        spec: PathBuf,
    },
    Resume {
        base_id: String,
        #[arg(long)]
        spec: Option<PathBuf>,
    },
    Status {
        base_id: String,
    },
    Destroy {
        base_id: String,
        #[arg(long)]
        confirm: bool,
    },
}

#[derive(Debug, Subcommand)]
enum OperationCommand {
    /// List persisted operations for the selected project.
    List {
        #[arg(long)]
        branch: Option<String>,
    },
    /// Show one operation and every resource lock it currently owns.
    Show { operation_id: String },
    /// Wait until an operation reaches a terminal state or the timeout expires.
    Watch {
        operation_id: String,
        #[arg(long, default_value_t = 1000, value_parser = clap::value_parser!(u64).range(100..))]
        interval_ms: u64,
        #[arg(long)]
        timeout_seconds: Option<u64>,
    },
    /// Request cancellation. The owner stops only at a persisted safe checkpoint.
    Cancel { operation_id: String },
    /// Recover a stale lock only after owner identity and heartbeat verification.
    Recover {
        operation_id: String,
        #[arg(long, default_value_t = 30, value_parser = clap::value_parser!(u64).range(15..))]
        stale_after_seconds: u64,
    },
    /// Resume base/branch creation or recover a snapshot operation from journal and live evidence.
    Resume { operation_id: String },
}

#[derive(Debug, Subcommand)]
enum KbCommand {
    /// Show the stored candidate set, compatibility diagnostics, and decision fingerprint.
    Candidates {
        #[arg(long)]
        branch: Option<String>,
    },
    /// Show the same persisted KB decision state as `kb candidates`.
    Status {
        #[arg(long)]
        branch: Option<String>,
    },
    /// Approve exactly one GUID from the persisted candidate set.
    Select {
        #[arg(long)]
        branch: Option<String>,
        #[arg(long)]
        guid: String,
    },
    /// Permanently reject one GUID for the current identity/catalog fingerprint.
    Reject {
        #[arg(long)]
        branch: Option<String>,
        #[arg(long)]
        guid: String,
        #[arg(long)]
        reason: String,
    },
}

#[derive(Debug, Subcommand)]
enum BranchCommand {
    /// Create a new branch. Existing incomplete branches must use `branch resume`.
    Create {
        #[arg(long)]
        base: String,
        #[arg(long)]
        kb: Option<String>,
        #[arg(long)]
        name: Option<String>,
    },
    /// Clone an immutable point from an existing branch into a new branch.
    Clone {
        #[arg(long)]
        source_branch: String,
        #[arg(long, conflicts_with = "source_working")]
        source_snapshot: Option<String>,
        #[arg(long, conflicts_with = "source_snapshot", requires = "checkpoint")]
        source_working: bool,
        #[arg(long, requires = "source_working")]
        checkpoint: Option<String>,
        #[arg(long)]
        name: String,
        #[arg(long, value_enum, default_value_t = BranchCloneModeArg::Linked)]
        mode: BranchCloneModeArg,
        #[arg(long)]
        stop: bool,
    },
    /// Resume an existing branch from its persisted recipe and resources.
    Resume { branch_id: String },
    Stop {
        #[arg(long)]
        branch: Option<String>,
        #[arg(long)]
        force: bool,
    },
    Start {
        #[arg(long)]
        branch: Option<String>,
    },
    /// Show the branch guest Windows release/build/edition/architecture.
    /// Running VMs are queried live; stopped VMs use clearly marked stored data.
    Identity {
        #[arg(long)]
        branch: Option<String>,
    },
    Screenshot {
        #[arg(long)]
        branch: Option<String>,
        #[arg(long)]
        output: Option<PathBuf>,
    },
    Powershell {
        #[arg(long)]
        script: PathBuf,
        #[arg(long)]
        branch: Option<String>,
        #[arg(long, default_value_t = 900)]
        timeout_seconds: u64,
    },
    /// Delete one project-owned branch VM and its differencing media.
    Destroy {
        branch_id: String,
        /// Compatibility acknowledgement; prefer --dry-run followed by --confirm-plan HASH.
        #[arg(long, conflicts_with_all = ["dry_run", "confirm_plan"])]
        confirm: bool,
        /// Print the complete machine-readable destroy plan without creating an operation.
        #[arg(long, conflicts_with_all = ["confirm", "confirm_plan"])]
        dry_run: bool,
        /// Execute only if the complete destroy plan still has this hash.
        #[arg(long, value_name = "HASH", conflicts_with_all = ["confirm", "dry_run"])]
        confirm_plan: Option<String>,
    },
}

#[derive(Debug, Clone, Copy, Serialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
enum BranchCloneModeArg {
    Linked,
    Full,
}

impl From<BranchCloneModeArg> for BranchCloneMode {
    fn from(value: BranchCloneModeArg) -> Self {
        match value {
            BranchCloneModeArg::Linked => Self::Linked,
            BranchCloneModeArg::Full => Self::Full,
        }
    }
}

#[derive(Debug, Subcommand)]
enum SnapshotCommand {
    /// List managed snapshots from SQLite, optionally comparing VirtualBox live state.
    List {
        /// Target branch; defaults to the current project cursor when unambiguous.
        #[arg(long)]
        branch: Option<String>,
        /// Probe VirtualBox twice and include live drift evidence; does not persist reconciliation.
        #[arg(long)]
        live: bool,
    },
    /// Render the managed snapshot tree and the separate working-state node.
    Tree {
        /// Target branch; defaults to the current project cursor when unambiguous.
        #[arg(long)]
        branch: Option<String>,
        /// Probe VirtualBox twice and include live drift evidence; does not persist reconciliation.
        #[arg(long)]
        live: bool,
    },
    /// Show the current materialization and working-state node.
    Current {
        /// Target branch; defaults to the current project cursor when unambiguous.
        #[arg(long)]
        branch: Option<String>,
        /// Probe VirtualBox twice and include live drift evidence; does not persist reconciliation.
        #[arg(long)]
        live: bool,
    },
    /// Show one managed snapshot resolved by exact name, UUID, or unique UUID prefix.
    Show {
        /// Exact snapshot name, UUID, or unique UUID prefix.
        reference: String,
        /// Target branch; defaults to the current project cursor when unambiguous.
        #[arg(long)]
        branch: Option<String>,
        /// Probe VirtualBox twice and include live context; does not persist reconciliation.
        #[arg(long)]
        live: bool,
    },
    /// Create a PoweredOff/non-Saved managed snapshot.
    Create {
        /// New branch-local snapshot name; names remain reserved after deletion.
        name: String,
        /// Target branch; defaults to the current project cursor when unambiguous.
        #[arg(long)]
        branch: Option<String>,
        /// User-facing description stored with the managed snapshot.
        #[arg(long)]
        description: Option<String>,
        /// Stop a running owned VM before taking the required cold snapshot.
        #[arg(long)]
        stop: bool,
    },
    /// Restore a managed snapshot; modified working state requires preserve or explicit discard.
    Checkout {
        /// Exact snapshot name, UUID, or unique UUID prefix to restore.
        reference: String,
        /// Target branch; defaults to the current project cursor when unambiguous.
        #[arg(long)]
        branch: Option<String>,
        /// Stop a running owned VM before execution; unavailable with --dry-run.
        #[arg(long)]
        stop: bool,
        /// Capture modified working state under this snapshot name before restoring.
        #[arg(long, value_name = "NAME", conflicts_with = "discard_working_state")]
        preserve_current_as: Option<String>,
        /// Explicitly allow modified working state to be discarded with a matching plan hash.
        #[arg(long)]
        discard_working_state: bool,
        /// Print a fingerprint-bound checkout plan without stopping or restoring the VM.
        #[arg(long, conflicts_with_all = ["stop", "confirm_plan"])]
        dry_run: bool,
        /// Fingerprint-bound hash returned by --dry-run or a precondition error.
        #[arg(long, value_name = "HASH", conflicts_with = "dry_run")]
        confirm_plan: Option<String>,
    },
    /// Verify the current pending materialization and restore its captured stable lifecycle.
    Verify {
        /// Target branch; defaults to the current project cursor when unambiguous.
        #[arg(long)]
        branch: Option<String>,
        /// Boot, verify guest identity/policy/transports, then restore the captured stable power state.
        #[arg(long)]
        start_and_return: bool,
    },
    /// Compare stored and live state, persisting only an append-only observation and safe drift state.
    Reconcile {
        /// Target branch; defaults to the current project cursor when unambiguous.
        #[arg(long)]
        branch: Option<String>,
    },
    /// Plan or execute deletion of one managed non-current leaf.
    Delete {
        /// Exact snapshot name, UUID, or unique UUID prefix to delete.
        reference: String,
        /// Target branch; defaults to the current project cursor when unambiguous.
        #[arg(long)]
        branch: Option<String>,
        /// Print blockers and a fingerprint-bound plan without deleting anything.
        #[arg(long, conflicts_with = "confirm_plan")]
        dry_run: bool,
        /// Fresh plan hash required to delete an available non-current leaf.
        #[arg(long, value_name = "HASH", conflicts_with = "dry_run")]
        confirm_plan: Option<String>,
    },
    /// Add user and optional backup-required protection reasons.
    Protect {
        /// Exact snapshot name, UUID, or unique UUID prefix to protect.
        reference: String,
        /// Target branch; defaults to the current project cursor when unambiguous.
        #[arg(long)]
        branch: Option<String>,
        /// Also bind a verified, restore-drilled backup as BACKUP_REQUIRED protection.
        #[arg(long, value_name = "BACKUP_ID")]
        require_backup: Option<String>,
    },
    /// Show protection reasons and active linked-clone dependencies for one snapshot.
    Protections {
        /// Exact snapshot name, UUID, or unique UUID prefix to inspect.
        reference: String,
        /// Target branch; defaults to the current project cursor when unambiguous.
        #[arg(long)]
        branch: Option<String>,
    },
    /// Remove only the unscoped USER protection after a fingerprint-bound confirmation.
    Unprotect {
        /// Exact snapshot name, UUID, or unique UUID prefix whose USER reason may be removed.
        reference: String,
        /// Target branch; defaults to the current project cursor when unambiguous.
        #[arg(long)]
        branch: Option<String>,
        /// Print the exact protection-removal plan without changing SQLite state.
        #[arg(long, conflicts_with = "confirm_plan")]
        dry_run: bool,
        /// Fresh plan hash authorizing removal of only the unscoped USER reason.
        #[arg(long, value_name = "HASH", conflicts_with = "dry_run")]
        confirm_plan: Option<String>,
    },
    /// Run a profile on a snapshot-derived ephemeral branch, commit results, revert, and destroy it.
    Test {
        /// Exact snapshot name, UUID, or unique UUID prefix used as the disposable test source.
        reference: String,
        /// Source branch; defaults to the current project cursor when unambiguous.
        #[arg(long)]
        branch: Option<String>,
        /// PowerShell test profile copied to and executed in the ephemeral branch.
        #[arg(long)]
        profile: PathBuf,
        /// Existing or creatable host directory for immutable test results.
        #[arg(long)]
        results: PathBuf,
    },
    /// Terminalize a quarantined test run after its ephemeral instance is verifiably destroyed.
    TestRecover {
        /// Quarantined snapshot test-run identifier to inspect and terminalize.
        test_run_id: String,
    },
    /// Create or verify a user-selected-path snapshot backup.
    Backup {
        #[command(subcommand)]
        command: SnapshotBackupCommand,
    },
}

#[derive(Debug, Subcommand)]
enum SnapshotBackupCommand {
    /// Export an immutable snapshot as a full copy under a user-selected storage root.
    Create {
        /// Exact snapshot name, UUID, or unique UUID prefix to copy.
        reference: String,
        /// Source branch; defaults to the current project cursor when unambiguous.
        #[arg(long)]
        branch: Option<String>,
        /// User-selected existing or creatable absolute backup root.
        #[arg(long)]
        destination: PathBuf,
    },
    /// Re-hash a backup and optionally boot its isolated restore copy.
    Verify {
        /// Backup identifier returned by snapshot backup create.
        backup_id: String,
        /// Boot an isolated disposable full-copy target, verify it, stop it, and remove it.
        #[arg(long)]
        restore_drill: bool,
    },
}

#[derive(Debug, Subcommand)]
enum DebugCommand {
    /// Enable guest kernel debugging and VirtualBox UART1 named-pipe transport.
    Enable {
        #[arg(long)]
        branch: Option<String>,
    },
    /// Disable guest kernel debugging and VirtualBox UART1.
    Disable {
        #[arg(long)]
        branch: Option<String>,
    },
    /// Show guest BCD, UART, VM, and host debugger state separately.
    Status {
        #[arg(long)]
        branch: Option<String>,
    },
    /// Print the manual classic KD/WinDbg serial-pipe connection command.
    Connection {
        #[arg(long)]
        branch: Option<String>,
        #[arg(long)]
        show_credential: bool,
    },
    /// Start the host classic debugger process. Requires an Administrator terminal.
    Start {
        #[arg(long)]
        branch: Option<String>,
    },
    /// Stop only the project-owned host classic debugger process.
    Stop {
        #[arg(long)]
        branch: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum AgentCommand {
    Tcp {
        #[command(subcommand)]
        command: AgentTcpCommand,
    },
    /// Read allowlisted agent service diagnostics through Guest Control.
    Diagnostics {
        #[arg(long)]
        branch: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum AgentTcpCommand {
    Enable {
        #[arg(long)]
        branch: Option<String>,
        #[arg(long, default_value_t = 24_921)]
        host_port: u16,
        #[arg(long, default_value_t = 49_821)]
        guest_port: u16,
    },
    Status {
        #[arg(long)]
        branch: Option<String>,
    },
    Disable {
        #[arg(long)]
        branch: Option<String>,
    },
    Active {
        #[arg(long)]
        branch: Option<String>,
    },
    Cancel {
        request_id: String,
        #[arg(long)]
        branch: Option<String>,
    },
    Journal {
        request_id: String,
        #[arg(long)]
        branch: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum DriverCommand {
    Inventory {
        #[arg(long)]
        branch: Option<String>,
    },
    Collect {
        #[arg(long)]
        service: String,
        #[arg(long)]
        branch: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum FileCommand {
    Root {
        #[arg(long)]
        branch: Option<String>,
    },
    Put {
        source: PathBuf,
        destination: String,
        #[arg(long)]
        branch: Option<String>,
        #[arg(long)]
        create_dirs: bool,
        #[arg(long)]
        overwrite: bool,
    },
    Get {
        source: String,
        destination: PathBuf,
        #[arg(long)]
        branch: Option<String>,
        #[arg(long)]
        create_dirs: bool,
        #[arg(long)]
        overwrite: bool,
    },
}

fn main() {
    let worker = std::thread::Builder::new()
        .name("winbranch-cli".to_owned())
        .stack_size(16 * 1024 * 1024)
        .spawn(run)
        .expect("failed to start WinBranch CLI worker");
    let result = match worker.join() {
        Ok(result) => result,
        Err(panic) => std::panic::resume_unwind(panic),
    };
    if let Err(error) = result {
        eprintln!("error: {error:#}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    JSON_OUTPUT.store(cli.json, Ordering::Relaxed);
    let host_context = detect_host_process_context()?;
    enforce_privilege_boundary(&cli.command, &host_context)?;
    if matches!(
        &cli.command,
        Command::Privilege {
            command: PrivilegeCommand::Status
        }
    ) {
        return print(&PrivilegeStatusReport::new(host_context));
    }
    let workspace = absolute(&cli.workspace)?;
    let state_path = if cli.state_db.is_absolute() {
        cli.state_db.clone()
    } else {
        workspace.join(&cli.state_db)
    };
    let store = StateStore::open(&state_path)
        .with_context(|| format!("failed to open state database {}", state_path.display()))?;
    let selected_project = if command_requires_project(&cli.command) {
        Some(resolve_project(
            &store,
            cli.project.as_deref(),
            cli.explicit,
        )?)
    } else {
        None
    };
    match privilege_requirement(&cli.command) {
        PrivilegeRequirement::NonElevatedVirtualBox => {
            store.claim_host_execution_context(
                "virtualbox-control",
                &host_context.user_sid,
                &host_context.username,
                &host_context.integrity_level,
                host_context.elevated,
            )?;
        }
        PrivilegeRequirement::Any | PrivilegeRequirement::ElevatedDebugger => {}
    }
    let orchestrator = NativeOrchestrator::new(
        store,
        &workspace,
        winbranch_vbox_backend::connect_default_backend,
    )
    .with_host_memory_reserve(cli.safe);
    let project = selected_project.as_deref().unwrap_or_default();
    let tracked_spec = tracked_operation_spec(&cli.command, project, &orchestrator)?;
    let operation_session = tracked_spec
        .as_ref()
        .map(|spec| {
            orchestrator.store().begin_operation_session(
                NewOperation {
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
                },
                &spec.resource_keys,
            )
        })
        .transpose()?;
    if let Some(session) = &operation_session {
        orchestrator.set_active_operation(Some(session.record().operation_id.clone()));
    }
    let ctrl_handler_installed = operation_session
        .as_ref()
        .is_some_and(|session| session.record().cancellable);
    let mut ctrl_c_relay = if ctrl_handler_installed {
        let session = operation_session
            .as_ref()
            .expect("cancellable operation session must exist");
        CTRL_C_COUNT.store(0, Ordering::SeqCst);
        set_console_ctrl_handler(true)?;
        if !cli.json {
            eprintln!(
                "Operation: {} (Ctrl+C once requests checkpoint cancellation; twice leaves recovery evidence)",
                session.record().operation_id
            );
        }
        Some(CtrlCCancelRelay::spawn(
            &state_path,
            session.record().operation_id.clone(),
        )?)
    } else {
        None
    };

    let result = (|| -> Result<()> {
        match cli.command {
            Command::Privilege { .. } => unreachable!("privilege status returns before DB setup"),
            Command::Credential { command } => match command {
                CredentialCommand::Set {
                    credential_id,
                    username,
                } => {
                    let password = rpassword::prompt_password("Windows VM password: ")?;
                    let report = orchestrator.set_credential(
                        &credential_id,
                        username.as_deref(),
                        &password,
                    )?;
                    drop(password);
                    print(&report)
                }
                CredentialCommand::Show { credential_id } => {
                    print(&orchestrator.show_credential(&credential_id)?)
                }
            },
            Command::Iso { command } => match command {
                IsoCommand::Register { path } => print(&orchestrator.register_iso(&path)?),
                IsoCommand::Scan => print(&orchestrator.scan_isos()?),
                IsoCommand::List => print(&orchestrator.iso_resources()?),
                IsoCommand::Inspect { iso_id } => print(&orchestrator.iso_resource(&iso_id)?),
            },
            Command::Base { command } => match command {
                BaseCommand::Create { spec } => print(&orchestrator.create_and_seal_base(&spec)?),
                BaseCommand::Resume { base_id, spec } => {
                    print(&orchestrator.resume_base_by_id(project, &base_id, spec.as_deref())?)
                }
                BaseCommand::Status { base_id } => print(
                    &orchestrator
                        .store()
                        .native_base(project, &base_id)?
                        .ok_or_else(|| {
                            anyhow::anyhow!("base {project}/{base_id} does not exist")
                        })?,
                ),
                BaseCommand::Destroy { base_id, confirm } => {
                    print(&orchestrator.destroy_base(project, &base_id, confirm)?)
                }
            },
            Command::Operation { command } => match command {
                OperationCommand::List { branch } => print(&json!({
                    "project": project,
                    "branch": branch,
                    "operations": orchestrator.store().operations(project, branch.as_deref())?,
                    "resource_locks": orchestrator.store().active_resource_locks(project)?,
                })),
                OperationCommand::Show { operation_id } => {
                    let operation =
                        orchestrator
                            .store()
                            .operation(&operation_id)?
                            .ok_or_else(|| {
                                anyhow::anyhow!("operation {operation_id:?} does not exist")
                            })?;
                    print(&json!({
                    "operation": operation,
                    "resource_locks": orchestrator
                        .store()
                        .operation_resource_locks(&operation_id)?,
                    "events": orchestrator.store().operation_events(&operation_id)?,
                    "receipt": orchestrator.store().operation_receipt(&operation_id)?,
                    }))
                }
                OperationCommand::Watch {
                    operation_id,
                    interval_ms,
                    timeout_seconds,
                } => print(&watch_operation(
                    orchestrator.store(),
                    &operation_id,
                    std::time::Duration::from_millis(interval_ms),
                    timeout_seconds.map(std::time::Duration::from_secs),
                )?),
                OperationCommand::Cancel { operation_id } => print(&cancel_operation(
                    orchestrator.store(),
                    &operation_id,
                    &host_context,
                )?),
                OperationCommand::Recover {
                    operation_id,
                    stale_after_seconds,
                } => print(&recover_operation(
                    orchestrator.store(),
                    &operation_id,
                    &host_context,
                    std::time::Duration::from_secs(stale_after_seconds),
                )?),
                OperationCommand::Resume { operation_id } => print(&resume_operation(
                    &orchestrator,
                    &operation_id,
                    &host_context,
                )?),
            },
            Command::Kb { command } => match command {
                KbCommand::Candidates { branch } | KbCommand::Status { branch } => {
                    print(&orchestrator.kb_candidates(project, branch.as_deref())?)
                }
                KbCommand::Select { branch, guid } => {
                    print(&orchestrator.kb_select(project, branch.as_deref(), &guid)?)
                }
                KbCommand::Reject {
                    branch,
                    guid,
                    reason,
                } => print(&orchestrator.kb_reject(project, branch.as_deref(), &guid, &reason)?),
            },
            Command::Use { branch_id } => print(&orchestrator.set_cursor(project, &branch_id)?),
            Command::Current => print(&orchestrator.current(project)?),
            Command::Status { branch } => print(&orchestrator.status(project, branch.as_deref())?),
            Command::Branch {
                command: BranchCommand::Create { base, kb, name },
            } => print(&orchestrator.create_branch(
                project,
                &base,
                kb.as_deref(),
                name.as_deref(),
            )?),
            Command::Branch {
                command:
                    BranchCommand::Clone {
                        source_branch,
                        source_snapshot,
                        source_working,
                        checkpoint,
                        name,
                        mode,
                        stop,
                    },
            } => {
                if stop {
                    orchestrator.stop_branch(project, Some(&source_branch), false)?;
                }
                print(&orchestrator.branch_clone_from_snapshot(
                    project,
                    &source_branch,
                    source_snapshot.as_deref(),
                    source_working,
                    checkpoint.as_deref(),
                    &name,
                    mode.into(),
                )?)
            }
            Command::Branch {
                command: BranchCommand::Resume { branch_id },
            } => print(&orchestrator.resume_branch(project, &branch_id)?),
            Command::Branch {
                command: BranchCommand::Stop { branch, force },
            } => print(&orchestrator.stop_branch(project, branch.as_deref(), force)?),
            Command::Branch {
                command: BranchCommand::Start { branch },
            } => print(&orchestrator.start_branch(project, branch.as_deref())?),
            Command::Branch {
                command: BranchCommand::Identity { branch },
            } => print(&orchestrator.branch_identity(project, branch.as_deref())?),
            Command::Branch {
                command: BranchCommand::Screenshot { branch, output },
            } => print(&orchestrator.screenshot_branch(
                project,
                branch.as_deref(),
                output.as_deref(),
            )?),
            Command::Branch {
                command:
                    BranchCommand::Powershell {
                        script,
                        branch,
                        timeout_seconds,
                    },
            } => print(&orchestrator.branch_powershell(
                project,
                branch.as_deref(),
                &script,
                std::time::Duration::from_secs(timeout_seconds),
            )?),
            Command::Branch {
                command:
                    BranchCommand::Destroy {
                        branch_id,
                        confirm,
                        dry_run,
                        confirm_plan,
                    },
            } => execute_branch_destroy(
                &orchestrator,
                project,
                &branch_id,
                confirm,
                dry_run,
                confirm_plan.as_deref(),
            ),
            Command::Snapshot { command } => match command {
                SnapshotCommand::List { branch, live } => print_snapshot_view(
                    &orchestrator.snapshot_view(project, branch.as_deref(), live)?,
                    SnapshotViewKind::List,
                ),
                SnapshotCommand::Tree { branch, live } => print_snapshot_view(
                    &orchestrator.snapshot_view(project, branch.as_deref(), live)?,
                    SnapshotViewKind::Tree,
                ),
                SnapshotCommand::Current { branch, live } => print_snapshot_view(
                    &orchestrator.snapshot_view(project, branch.as_deref(), live)?,
                    SnapshotViewKind::Current,
                ),
                SnapshotCommand::Show {
                    reference,
                    branch,
                    live,
                } => {
                    let view = orchestrator.snapshot_view(project, branch.as_deref(), live)?;
                    let snapshot = orchestrator
                        .store()
                        .resolve_snapshot_ref(&view.branch_instance_id, &reference)?;
                    let blockers = orchestrator
                        .store()
                        .snapshot_delete_blockers(&snapshot.snapshot_uuid)?;
                    print_snapshot_show(&json!({
                        "snapshot": snapshot,
                        "blockers": blockers,
                        "context": view,
                    }))
                }
                SnapshotCommand::Create {
                    name,
                    branch,
                    description,
                    stop,
                } => {
                    if stop {
                        orchestrator.stop_branch(project, branch.as_deref(), false)?;
                    }
                    print(&orchestrator.snapshot_create(
                        project,
                        branch.as_deref(),
                        &name,
                        description.as_deref(),
                    )?)
                }
                SnapshotCommand::Checkout {
                    reference,
                    branch,
                    stop,
                    preserve_current_as,
                    discard_working_state,
                    dry_run,
                    confirm_plan,
                } => {
                    if dry_run {
                        print(&orchestrator.snapshot_checkout_plan(
                            project,
                            branch.as_deref(),
                            &reference,
                            preserve_current_as.as_deref(),
                            discard_working_state,
                        )?)
                    } else {
                        if stop {
                            orchestrator.stop_branch(project, branch.as_deref(), false)?;
                        }
                        print(&orchestrator.snapshot_checkout(
                            project,
                            branch.as_deref(),
                            &reference,
                            preserve_current_as.as_deref(),
                            discard_working_state,
                            confirm_plan.as_deref(),
                        )?)
                    }
                }
                SnapshotCommand::Verify {
                    branch,
                    start_and_return,
                } => print(&orchestrator.snapshot_verify(
                    project,
                    branch.as_deref(),
                    start_and_return,
                )?),
                SnapshotCommand::Reconcile { branch } => {
                    print(&orchestrator.snapshot_reconcile(project, branch.as_deref())?)
                }
                SnapshotCommand::Delete {
                    reference,
                    branch,
                    dry_run,
                    confirm_plan,
                } => {
                    if dry_run {
                        if confirm_plan.is_some() {
                            bail!(
                                "snapshot delete --dry-run cannot be combined with --confirm-plan"
                            );
                        }
                        print(&orchestrator.snapshot_delete_plan(
                            project,
                            branch.as_deref(),
                            &reference,
                        )?)
                    } else {
                        let confirm_plan = confirm_plan.as_deref().ok_or_else(|| {
                            anyhow::anyhow!(
                                "snapshot delete requires --dry-run or --confirm-plan HASH"
                            )
                        })?;
                        print(&orchestrator.snapshot_delete(
                            project,
                            branch.as_deref(),
                            &reference,
                            confirm_plan,
                        )?)
                    }
                }
                SnapshotCommand::Protect {
                    reference,
                    branch,
                    require_backup,
                } => print(&orchestrator.snapshot_protect(
                    project,
                    branch.as_deref(),
                    &reference,
                    require_backup.as_deref(),
                )?),
                SnapshotCommand::Protections { reference, branch } => print(
                    &orchestrator.snapshot_protections(project, branch.as_deref(), &reference)?,
                ),
                SnapshotCommand::Unprotect {
                    reference,
                    branch,
                    dry_run,
                    confirm_plan,
                } => {
                    if dry_run {
                        print(&orchestrator.snapshot_unprotect_plan(
                            project,
                            branch.as_deref(),
                            &reference,
                        )?)
                    } else {
                        let confirm_plan = confirm_plan.as_deref().ok_or_else(|| {
                            anyhow::anyhow!(
                                "snapshot unprotect requires --dry-run or --confirm-plan HASH"
                            )
                        })?;
                        print(&orchestrator.snapshot_unprotect(
                            project,
                            branch.as_deref(),
                            &reference,
                            confirm_plan,
                        )?)
                    }
                }
                SnapshotCommand::Test {
                    reference,
                    branch,
                    profile,
                    results,
                } => print(&orchestrator.snapshot_test(
                    project,
                    branch.as_deref(),
                    &reference,
                    &profile,
                    &results,
                )?),
                SnapshotCommand::TestRecover { test_run_id } => {
                    print(&orchestrator.snapshot_test_recover(project, &test_run_id)?)
                }
                SnapshotCommand::Backup { command } => match command {
                    SnapshotBackupCommand::Create {
                        reference,
                        branch,
                        destination,
                    } => print(&orchestrator.snapshot_backup_create(
                        project,
                        branch.as_deref(),
                        &reference,
                        &destination,
                    )?),
                    SnapshotBackupCommand::Verify {
                        backup_id,
                        restore_drill,
                    } => print(&orchestrator.snapshot_backup_verify(
                        project,
                        &backup_id,
                        restore_drill,
                    )?),
                },
            },
            Command::Agent {
                command:
                    AgentCommand::Tcp {
                        command:
                            AgentTcpCommand::Enable {
                                branch,
                                host_port,
                                guest_port,
                            },
                    },
            } => print(&orchestrator.agent_tcp_enable(
                project,
                branch.as_deref(),
                host_port,
                guest_port,
            )?),
            Command::Agent {
                command:
                    AgentCommand::Tcp {
                        command: AgentTcpCommand::Status { branch },
                    },
            } => print(&orchestrator.agent_tcp_status(project, branch.as_deref())?),
            Command::Agent {
                command:
                    AgentCommand::Tcp {
                        command: AgentTcpCommand::Disable { branch },
                    },
            } => print(&orchestrator.agent_tcp_disable(project, branch.as_deref())?),
            Command::Agent {
                command:
                    AgentCommand::Tcp {
                        command: AgentTcpCommand::Active { branch },
                    },
            } => print(&orchestrator.agent_tcp_active(project, branch.as_deref())?),
            Command::Agent {
                command:
                    AgentCommand::Tcp {
                        command: AgentTcpCommand::Cancel { request_id, branch },
                    },
            } => print(&orchestrator.agent_tcp_cancel(project, branch.as_deref(), &request_id)?),
            Command::Agent {
                command:
                    AgentCommand::Tcp {
                        command: AgentTcpCommand::Journal { request_id, branch },
                    },
            } => print(&orchestrator.agent_tcp_journal(project, branch.as_deref(), &request_id)?),
            Command::Agent {
                command: AgentCommand::Diagnostics { branch },
            } => print(&orchestrator.agent_diagnostics(project, branch.as_deref())?),
            Command::Driver {
                command: DriverCommand::Inventory { branch },
            } => print(&orchestrator.driver_inventory(project, branch.as_deref())?),
            Command::Driver {
                command: DriverCommand::Collect { service, branch },
            } => print(&orchestrator.driver_collect(project, branch.as_deref(), &service)?),
            Command::File {
                command: FileCommand::Root { branch },
            } => print(&orchestrator.branch_file_root(project, branch.as_deref())?),
            Command::File {
                command:
                    FileCommand::Put {
                        source,
                        destination,
                        branch,
                        create_dirs,
                        overwrite,
                    },
            } => print(&orchestrator.branch_file_put(
                project,
                branch.as_deref(),
                &source,
                &destination,
                create_dirs,
                overwrite,
            )?),
            Command::File {
                command:
                    FileCommand::Get {
                        source,
                        destination,
                        branch,
                        create_dirs,
                        overwrite,
                    },
            } => print(&orchestrator.branch_file_get(
                project,
                branch.as_deref(),
                &source,
                &destination,
                create_dirs,
                overwrite,
            )?),
            Command::Debug {
                command: DebugCommand::Enable { branch },
            } => print(&orchestrator.debug_set_enabled(project, branch.as_deref(), true)?),
            Command::Debug {
                command: DebugCommand::Disable { branch },
            } => print(&orchestrator.debug_set_enabled(project, branch.as_deref(), false)?),
            Command::Debug {
                command: DebugCommand::Status { branch },
            } => print(&orchestrator.debug_status(project, branch.as_deref())?),
            Command::Debug {
                command:
                    DebugCommand::Connection {
                        branch,
                        show_credential,
                    },
            } => print(&orchestrator.debug_connection(
                project,
                branch.as_deref(),
                show_credential,
            )?),
            Command::Debug {
                command: DebugCommand::Start { branch },
            } => print(&orchestrator.debug_start(project, branch.as_deref())?),
            Command::Debug {
                command: DebugCommand::Stop { branch },
            } => print(&orchestrator.debug_stop(project, branch.as_deref())?),
            Command::Collect { branch } => {
                print(&orchestrator.collect(project, branch.as_deref())?)
            }
            Command::Destroy {
                branch_id,
                confirm,
                dry_run,
                confirm_plan,
            } => execute_branch_destroy(
                &orchestrator,
                project,
                &branch_id,
                confirm,
                dry_run,
                confirm_plan.as_deref(),
            ),
        }
    })();
    if let Some(relay) = &mut ctrl_c_relay {
        relay.stop();
    }
    if ctrl_handler_installed {
        set_console_ctrl_handler(false)?;
    }
    orchestrator.set_active_operation(None);

    match (operation_session, result) {
        (Some(session), Ok(())) => {
            session.succeed(None)?;
            Ok(())
        }
        (Some(session), Err(error)) => {
            let message = format!("{error:#}");
            let error_code = operation_error_code(&message);
            let operation_id = session.record().operation_id.clone();
            let next_actions = operation_failure_next_actions(
                &error_code,
                &operation_id,
                &session.record().project_id,
                session.record().branch_id.as_deref(),
            );
            if error_code == "OPERATION_CANCELLED" {
                session.interrupt(&message, "STOPPED_AT_PERSISTED_CHECKPOINT", &next_actions)?;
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
    }
}

fn execute_branch_destroy(
    orchestrator: &NativeOrchestrator,
    project: &str,
    branch_id: &str,
    confirm: bool,
    dry_run: bool,
    confirm_plan: Option<&str>,
) -> Result<()> {
    if dry_run {
        return print(&orchestrator.branch_destroy_plan(project, branch_id)?);
    }
    if let Some(plan_hash) = confirm_plan {
        return print(&orchestrator.destroy_branch_with_plan(project, branch_id, plan_hash)?);
    }
    if confirm {
        return print(&orchestrator.destroy_branch(project, branch_id, true)?);
    }
    bail!("branch destroy requires --dry-run, --confirm-plan HASH, or --confirm")
}

fn command_requires_project(command: &Command) -> bool {
    !matches!(
        command,
        Command::Privilege { .. }
            | Command::Credential { .. }
            | Command::Iso { .. }
            | Command::Base {
                command: BaseCommand::Create { .. }
            }
            | Command::Operation {
                command: OperationCommand::Show { .. }
                    | OperationCommand::Watch { .. }
                    | OperationCommand::Cancel { .. }
                    | OperationCommand::Recover { .. }
                    | OperationCommand::Resume { .. }
            }
    )
}

fn resolve_project(store: &StateStore, requested: Option<&str>, explicit: bool) -> Result<String> {
    if let Some(project) = requested.map(str::trim).filter(|value| !value.is_empty()) {
        return Ok(project.to_owned());
    }
    if explicit {
        bail!(
            "--explicit requires --project PROJECT_ID for this command; global options may be placed before or after the subcommand"
        );
    }

    let projects = store.project_ids()?;
    match projects.as_slice() {
        [project] => Ok(project.clone()),
        [] => bail!(
            "no project exists in this state database; create a base with `base create --spec <base.yaml>` or specify --project PROJECT_ID"
        ),
        _ => bail!(
            "multiple projects exist in this state database: {}. Select one with --project PROJECT_ID",
            projects.join(", ")
        ),
    }
}

#[derive(Debug)]
struct TrackedOperationSpec {
    project_id: String,
    branch_id: Option<String>,
    operation: &'static str,
    request: Value,
    previous_lifecycle: Option<String>,
    resource_keys: Vec<String>,
    cancellable: bool,
}

fn tracked_operation_spec(
    command: &Command,
    project: &str,
    orchestrator: &NativeOrchestrator,
) -> Result<Option<TrackedOperationSpec>> {
    let store = orchestrator.store();
    let spec = match command {
        Command::Credential {
            command:
                CredentialCommand::Set {
                    credential_id,
                    username,
                },
        } => global_operation_spec(
            "credential.set",
            json!({"credential_id": credential_id, "username": username}),
            format!("global/credential/{credential_id}"),
            false,
        ),
        Command::Iso {
            command: IsoCommand::Register { path },
        } => global_operation_spec(
            "iso.register",
            json!({"path": path}),
            "global/iso-registry".to_owned(),
            true,
        ),
        Command::Iso {
            command: IsoCommand::Scan,
        } => global_operation_spec(
            "iso.scan",
            json!({}),
            "global/iso-registry".to_owned(),
            true,
        ),
        Command::Base {
            command: BaseCommand::Create { spec },
        } => {
            let loaded = orchestrator.load_base_spec(spec)?;
            tracked_base_operation_spec(
                store,
                &loaded.spec.project,
                &loaded.spec.base_id,
                "base.create",
                json!({"spec": loaded.source_path}),
                true,
            )?
        }
        Command::Base {
            command: BaseCommand::Resume { base_id, spec },
        } => tracked_base_operation_spec(
            store,
            project,
            base_id,
            "base.resume",
            json!({"base_id": base_id, "spec": spec}),
            true,
        )?,
        Command::Base {
            command: BaseCommand::Destroy { base_id, confirm },
        } => tracked_base_operation_spec(
            store,
            project,
            base_id,
            "base.destroy",
            json!({"base_id": base_id, "confirm": confirm}),
            false,
        )?,
        Command::Use { branch_id } => TrackedOperationSpec {
            project_id: project.to_owned(),
            branch_id: Some(branch_id.clone()),
            operation: "project.cursor.use",
            request: json!({"branch_id": branch_id}),
            previous_lifecycle: None,
            resource_keys: vec![format!("project/{project}/cursor")],
            cancellable: false,
        },
        Command::Kb {
            command: KbCommand::Select { branch, guid },
        } => tracked_branch_operation_spec(
            store,
            project,
            branch.as_deref(),
            "kb.select",
            json!({"branch": branch, "guid": guid}),
            false,
        )?,
        Command::Kb {
            command:
                KbCommand::Reject {
                    branch,
                    guid,
                    reason,
                },
        } => tracked_branch_operation_spec(
            store,
            project,
            branch.as_deref(),
            "kb.reject",
            json!({"branch": branch, "guid": guid, "reason": reason}),
            false,
        )?,
        Command::Branch {
            command: BranchCommand::Create { base, kb, name },
        } => {
            let normalized_kb = kb.as_ref().map(|value| value.to_ascii_uppercase());
            let branch_id = name.clone().unwrap_or_else(|| {
                normalized_kb.as_deref().map_or_else(
                    || format!("{base}-control"),
                    |kb| format!("{base}-{}", kb.to_ascii_lowercase()),
                )
            });
            let mut spec = tracked_base_operation_spec(
                store,
                project,
                base,
                "branch.create",
                json!({"base_id": base, "branch_id": branch_id, "kb": normalized_kb}),
                true,
            )?;
            spec.branch_id = Some(branch_id.clone());
            spec.resource_keys
                .push(format!("project/{project}/branch/{branch_id}"));
            if let Some(existing) = store.native_branch(project, &branch_id)? {
                spec.previous_lifecycle = Some(existing.state.to_string());
                if let Some(vm_uuid) = existing.vm_uuid {
                    spec.resource_keys.push(format!("vm/{vm_uuid}"));
                }
            }
            spec
        }
        Command::Branch {
            command:
                BranchCommand::Clone {
                    source_branch,
                    source_snapshot,
                    source_working,
                    checkpoint,
                    name,
                    mode,
                    stop,
                },
        } => {
            let mut spec = tracked_branch_operation_spec(
                store,
                project,
                Some(source_branch),
                "branch.clone.snapshot",
                json!({
                    "source_branch":source_branch,
                    "source_snapshot":source_snapshot,
                    "source_working":source_working,
                    "checkpoint":checkpoint,
                    "target_branch":name,
                    "mode":mode,
                    "stop":stop,
                }),
                true,
            )?;
            spec.resource_keys
                .push(format!("project/{project}/branch/{name}"));
            spec.resource_keys
                .push(format!("project/{project}/branch-target-path/{name}"));
            spec
        }
        Command::Branch {
            command: BranchCommand::Resume { branch_id },
        } => tracked_branch_operation_spec(
            store,
            project,
            Some(branch_id),
            "branch.resume",
            json!({"branch": branch_id}),
            true,
        )?,
        Command::Branch {
            command: BranchCommand::Stop { branch, force },
        } => tracked_branch_operation_spec(
            store,
            project,
            branch.as_deref(),
            "branch.stop",
            json!({"branch": branch, "force": force}),
            true,
        )?,
        Command::Branch {
            command: BranchCommand::Start { branch },
        } => tracked_branch_operation_spec(
            store,
            project,
            branch.as_deref(),
            "branch.start",
            json!({"branch": branch}),
            true,
        )?,
        Command::Branch {
            command: BranchCommand::Identity { branch },
        } => tracked_branch_operation_spec(
            store,
            project,
            branch.as_deref(),
            "branch.identity.refresh",
            json!({"branch": branch}),
            true,
        )?,
        Command::Branch {
            command: BranchCommand::Screenshot { branch, output },
        } => tracked_branch_operation_spec(
            store,
            project,
            branch.as_deref(),
            "branch.screenshot",
            json!({"branch": branch, "output": output}),
            true,
        )?,
        Command::Branch {
            command:
                BranchCommand::Powershell {
                    script,
                    branch,
                    timeout_seconds,
                },
        } => tracked_branch_operation_spec(
            store,
            project,
            branch.as_deref(),
            "branch.powershell",
            json!({"branch": branch, "script": script, "timeout_seconds": timeout_seconds}),
            true,
        )?,
        Command::Branch {
            command: BranchCommand::Destroy { dry_run: true, .. },
        }
        | Command::Destroy { dry_run: true, .. } => return Ok(None),
        Command::Branch {
            command:
                BranchCommand::Destroy {
                    branch_id,
                    confirm,
                    dry_run: false,
                    confirm_plan,
                },
        }
        | Command::Destroy {
            branch_id,
            confirm,
            dry_run: false,
            confirm_plan,
        } => tracked_branch_operation_spec(
            store,
            project,
            Some(branch_id),
            "branch.destroy",
            json!({"branch": branch_id, "confirm": confirm, "confirm_plan": confirm_plan}),
            false,
        )?,
        Command::Snapshot { command } => match command {
            SnapshotCommand::List { .. }
            | SnapshotCommand::Tree { .. }
            | SnapshotCommand::Current { .. }
            | SnapshotCommand::Show { .. }
            | SnapshotCommand::Checkout { dry_run: true, .. }
            | SnapshotCommand::Delete { dry_run: true, .. }
            | SnapshotCommand::Protections { .. }
            | SnapshotCommand::Unprotect { dry_run: true, .. } => return Ok(None),
            SnapshotCommand::Create {
                name,
                branch,
                description,
                stop,
            } => tracked_branch_operation_spec(
                store,
                project,
                branch.as_deref(),
                "snapshot.create",
                json!({"branch":branch,"name":name,"description":description,"stop":stop}),
                true,
            )?,
            SnapshotCommand::Checkout {
                reference,
                branch,
                stop,
                preserve_current_as,
                discard_working_state,
                dry_run: false,
                confirm_plan,
            } => tracked_branch_operation_spec(
                store,
                project,
                branch.as_deref(),
                "snapshot.checkout",
                json!({
                    "branch":branch,
                    "reference":reference,
                    "stop":stop,
                    "preserve_current_as":preserve_current_as,
                    "discard_working_state":discard_working_state,
                    "dry_run":false,
                    "confirm_plan":confirm_plan,
                }),
                true,
            )?,
            SnapshotCommand::Verify {
                branch,
                start_and_return,
            } => tracked_branch_operation_spec(
                store,
                project,
                branch.as_deref(),
                "snapshot.verify",
                json!({"branch":branch,"start_and_return":start_and_return}),
                true,
            )?,
            SnapshotCommand::Reconcile { branch } => tracked_branch_operation_spec(
                store,
                project,
                branch.as_deref(),
                "snapshot.reconcile",
                json!({"branch":branch}),
                false,
            )?,
            SnapshotCommand::Delete {
                reference,
                branch,
                dry_run: false,
                confirm_plan,
            } => tracked_branch_operation_spec(
                store,
                project,
                branch.as_deref(),
                "snapshot.delete",
                json!({"branch":branch,"reference":reference,"confirm_plan":confirm_plan}),
                false,
            )?,
            SnapshotCommand::Protect {
                reference,
                branch,
                require_backup,
            } => tracked_branch_operation_spec(
                store,
                project,
                branch.as_deref(),
                "snapshot.protect",
                json!({"branch":branch,"reference":reference,"require_backup":require_backup}),
                false,
            )?,
            SnapshotCommand::Unprotect {
                reference,
                branch,
                dry_run: false,
                confirm_plan,
            } => tracked_branch_operation_spec(
                store,
                project,
                branch.as_deref(),
                "snapshot.unprotect",
                json!({"branch":branch,"reference":reference,"confirm_plan":confirm_plan}),
                false,
            )?,
            SnapshotCommand::Test {
                reference,
                branch,
                profile,
                results,
            } => {
                let mut spec = tracked_branch_operation_spec(
                    store,
                    project,
                    branch.as_deref(),
                    "snapshot.test",
                    json!({
                        "branch":branch,
                        "reference":reference,
                        "profile":profile,
                        "results":results,
                    }),
                    true,
                )?;
                spec.resource_keys
                    .push(format!("project/{project}/snapshot-tests"));
                spec.resource_keys.push(format!(
                    "snapshot-test-results/{}",
                    content_hash(&json!(results))?
                ));
                spec
            }
            SnapshotCommand::TestRecover { test_run_id } => {
                let run = store.snapshot_test_run(test_run_id)?.ok_or_else(|| {
                    anyhow::anyhow!("snapshot test run {test_run_id:?} does not exist")
                })?;
                let source = store
                    .branch_instance(&run.source_branch_instance_id)?
                    .ok_or_else(|| anyhow::anyhow!("snapshot test source instance is missing"))?;
                if source.project_id != project {
                    bail!(
                        "snapshot test run {test_run_id} belongs to project {}",
                        source.project_id
                    );
                }
                let mut resource_keys = vec![
                    format!("snapshot-test-run/{test_run_id}"),
                    format!(
                        "project/{project}/branch-instance/{}/snapshots",
                        source.branch_instance_id
                    ),
                ];
                if let Some(target) = run.ephemeral_branch_instance_id.as_deref() {
                    resource_keys.push(format!(
                        "project/{project}/branch-instance/{target}/snapshots"
                    ));
                }
                TrackedOperationSpec {
                    project_id: project.to_owned(),
                    branch_id: Some(source.branch_id),
                    operation: "snapshot.test.recover",
                    request: json!({"test_run_id":test_run_id}),
                    previous_lifecycle: None,
                    resource_keys,
                    cancellable: false,
                }
            }
            SnapshotCommand::Backup {
                command:
                    SnapshotBackupCommand::Create {
                        reference,
                        branch,
                        destination,
                    },
            } => {
                let mut spec = tracked_branch_operation_spec(
                    store,
                    project,
                    branch.as_deref(),
                    "snapshot.backup.create",
                    json!({
                        "branch":branch,
                        "reference":reference,
                        "destination":destination,
                    }),
                    true,
                )?;
                spec.resource_keys.push(format!(
                    "backup-destination/{}",
                    content_hash(&json!(destination))?
                ));
                spec
            }
            SnapshotCommand::Backup {
                command:
                    SnapshotBackupCommand::Verify {
                        backup_id,
                        restore_drill,
                    },
            } => {
                let backup = store.snapshot_backup(backup_id)?.ok_or_else(|| {
                    anyhow::anyhow!("snapshot backup {backup_id:?} does not exist")
                })?;
                let instance = store
                    .branch_instance(&backup.branch_instance_id)?
                    .ok_or_else(|| anyhow::anyhow!("backup source branch instance is missing"))?;
                if instance.project_id != project {
                    bail!(
                        "backup {backup_id} belongs to project {}",
                        instance.project_id
                    );
                }
                let mut resource_keys = vec![
                    format!("snapshot-backup/{backup_id}"),
                    format!(
                        "project/{project}/branch-instance/{}/snapshots",
                        instance.branch_instance_id
                    ),
                ];
                if let Some(machine_id) = backup
                    .manifest
                    .get("backup_machine_id")
                    .and_then(Value::as_str)
                {
                    resource_keys.push(format!("vm/{machine_id}"));
                }
                TrackedOperationSpec {
                    project_id: project.to_owned(),
                    branch_id: Some(instance.branch_id),
                    operation: "snapshot.backup.verify",
                    request: json!({"backup_id":backup_id,"restore_drill":restore_drill}),
                    previous_lifecycle: None,
                    resource_keys,
                    cancellable: *restore_drill,
                }
            }
        },
        Command::Agent {
            command:
                AgentCommand::Tcp {
                    command:
                        AgentTcpCommand::Enable {
                            branch,
                            host_port,
                            guest_port,
                        },
                },
        } => tracked_branch_operation_spec(
            store,
            project,
            branch.as_deref(),
            "agent.tcp.enable",
            json!({"branch": branch, "host_port": host_port, "guest_port": guest_port}),
            true,
        )?,
        Command::Agent {
            command:
                AgentCommand::Tcp {
                    command: AgentTcpCommand::Disable { branch },
                },
        } => tracked_branch_operation_spec(
            store,
            project,
            branch.as_deref(),
            "agent.tcp.disable",
            json!({"branch": branch}),
            true,
        )?,
        Command::Agent {
            command:
                AgentCommand::Tcp {
                    command: AgentTcpCommand::Cancel { request_id, branch },
                },
        } => tracked_branch_operation_spec(
            store,
            project,
            branch.as_deref(),
            "agent.tcp.cancel",
            json!({"branch": branch, "request_id": request_id}),
            false,
        )?,
        Command::Driver {
            command: DriverCommand::Inventory { branch },
        } => tracked_branch_operation_spec(
            store,
            project,
            branch.as_deref(),
            "driver.inventory",
            json!({"branch": branch}),
            true,
        )?,
        Command::Driver {
            command: DriverCommand::Collect { service, branch },
        } => tracked_branch_operation_spec(
            store,
            project,
            branch.as_deref(),
            "driver.collect",
            json!({"branch": branch, "service": service}),
            true,
        )?,
        Command::File {
            command:
                FileCommand::Put {
                    source,
                    destination,
                    branch,
                    create_dirs,
                    overwrite,
                },
        } => tracked_branch_operation_spec(
            store,
            project,
            branch.as_deref(),
            "file.put",
            json!({"branch": branch, "source": source, "destination": destination, "create_dirs": create_dirs, "overwrite": overwrite}),
            true,
        )?,
        Command::File {
            command:
                FileCommand::Get {
                    source,
                    destination,
                    branch,
                    create_dirs,
                    overwrite,
                },
        } => tracked_branch_operation_spec(
            store,
            project,
            branch.as_deref(),
            "file.get",
            json!({"branch": branch, "source": source, "destination": destination, "create_dirs": create_dirs, "overwrite": overwrite}),
            true,
        )?,
        Command::Debug {
            command: DebugCommand::Enable { branch },
        } => tracked_branch_operation_spec(
            store,
            project,
            branch.as_deref(),
            "debug.guest.enable",
            json!({"branch": branch}),
            true,
        )?,
        Command::Debug {
            command: DebugCommand::Disable { branch },
        } => tracked_branch_operation_spec(
            store,
            project,
            branch.as_deref(),
            "debug.guest.disable",
            json!({"branch": branch}),
            true,
        )?,
        Command::Debug {
            command: DebugCommand::Start { branch },
        } => tracked_branch_operation_spec(
            store,
            project,
            branch.as_deref(),
            "debug.host.start",
            json!({"branch": branch}),
            true,
        )?,
        Command::Debug {
            command: DebugCommand::Stop { branch },
        } => tracked_branch_operation_spec(
            store,
            project,
            branch.as_deref(),
            "debug.host.stop",
            json!({"branch": branch}),
            true,
        )?,
        Command::Collect { branch } => tracked_branch_operation_spec(
            store,
            project,
            branch.as_deref(),
            "artifact.collect",
            json!({"branch": branch}),
            true,
        )?,
        Command::Operation {
            command: OperationCommand::Resume { operation_id },
        } => {
            let source = store
                .operation(operation_id)?
                .ok_or_else(|| anyhow::anyhow!("operation {operation_id:?} does not exist"))?;
            if let Some(branch_id) = source.branch_id.as_deref() {
                let mut spec = tracked_branch_operation_spec(
                    store,
                    &source.project_id,
                    Some(branch_id),
                    "operation.resume",
                    json!({"source_operation_id": operation_id}),
                    true,
                )?;
                if source.operation == "branch.clone.snapshot"
                    && let Some(target) =
                        source.request.get("target_branch").and_then(Value::as_str)
                {
                    spec.resource_keys
                        .push(format!("project/{}/branch/{target}", source.project_id));
                    spec.resource_keys.push(format!(
                        "project/{}/branch-target-path/{target}",
                        source.project_id
                    ));
                }
                if source.operation == "snapshot.backup.create"
                    && let Some(destination) =
                        source.request.get("destination").and_then(Value::as_str)
                {
                    spec.resource_keys.push(format!(
                        "backup-destination/{}",
                        content_hash(&json!(destination))?
                    ));
                }
                spec
            } else if let Some(base_id) = source.request.get("base_id").and_then(Value::as_str) {
                tracked_base_operation_spec(
                    store,
                    &source.project_id,
                    base_id,
                    "operation.resume",
                    json!({"source_operation_id": operation_id}),
                    true,
                )?
            } else if let Some(spec_path) = source.request.get("spec").and_then(Value::as_str) {
                let loaded = orchestrator.load_base_spec(Path::new(spec_path))?;
                tracked_base_operation_spec(
                    store,
                    &loaded.spec.project,
                    &loaded.spec.base_id,
                    "operation.resume",
                    json!({"source_operation_id": operation_id}),
                    true,
                )?
            } else {
                bail!(
                    "operation {operation_id:?} does not contain a resumable branch or base target"
                );
            }
        }
        Command::Privilege { .. }
        | Command::Credential {
            command: CredentialCommand::Show { .. },
        }
        | Command::Iso {
            command: IsoCommand::List | IsoCommand::Inspect { .. },
        }
        | Command::Base {
            command: BaseCommand::Status { .. },
        }
        | Command::Operation { .. }
        | Command::Kb {
            command: KbCommand::Candidates { .. } | KbCommand::Status { .. },
        }
        | Command::Current
        | Command::Status { .. }
        | Command::Agent {
            command:
                AgentCommand::Tcp {
                    command:
                        AgentTcpCommand::Status { .. }
                        | AgentTcpCommand::Active { .. }
                        | AgentTcpCommand::Journal { .. },
                }
                | AgentCommand::Diagnostics { .. },
        }
        | Command::File {
            command: FileCommand::Root { .. },
        }
        | Command::Debug {
            command: DebugCommand::Status { .. } | DebugCommand::Connection { .. },
        } => return Ok(None),
    };
    Ok(Some(spec))
}

fn global_operation_spec(
    operation: &'static str,
    request: Value,
    resource_key: String,
    cancellable: bool,
) -> TrackedOperationSpec {
    TrackedOperationSpec {
        project_id: "__global__".to_owned(),
        branch_id: None,
        operation,
        request,
        previous_lifecycle: None,
        resource_keys: vec![resource_key],
        cancellable,
    }
}

fn tracked_base_operation_spec(
    store: &StateStore,
    project: &str,
    base_id: &str,
    operation: &'static str,
    request: Value,
    cancellable: bool,
) -> Result<TrackedOperationSpec> {
    let existing = store.native_base(project, base_id)?;
    let mut resource_keys = vec![format!("project/{project}/base/{base_id}")];
    if let Some(vm_uuid) = existing
        .as_ref()
        .and_then(|record| record.vm_uuid.as_deref())
    {
        resource_keys.push(format!("vm/{vm_uuid}"));
    }
    Ok(TrackedOperationSpec {
        project_id: project.to_owned(),
        branch_id: None,
        operation,
        request,
        previous_lifecycle: existing.map(|record| record.state.to_string()),
        resource_keys,
        cancellable,
    })
}

fn tracked_branch_operation_spec(
    store: &StateStore,
    project: &str,
    requested_branch: Option<&str>,
    operation: &'static str,
    request: Value,
    cancellable: bool,
) -> Result<TrackedOperationSpec> {
    let branch_id = match requested_branch {
        Some(branch_id) => branch_id.to_owned(),
        None => store.cursor(project)?.ok_or_else(|| {
            anyhow::anyhow!(
                "project {project:?} has no current branch; pass --branch BRANCH_ID or select one with `use BRANCH_ID`"
            )
        })?,
    };
    let branch = store
        .native_branch(project, &branch_id)?
        .ok_or_else(|| anyhow::anyhow!("branch {project}/{branch_id} does not exist"))?;
    let mut resource_keys = vec![
        format!("project/{project}/base/{}", branch.base_id),
        format!("project/{project}/branch/{branch_id}"),
    ];
    if let Some(vm_uuid) = &branch.vm_uuid {
        resource_keys.push(format!("vm/{vm_uuid}"));
    }
    if let Some(instance) = store.active_branch_instance(project, &branch_id)? {
        resource_keys.push(format!(
            "project/{project}/branch-instance/{}/snapshots",
            instance.branch_instance_id
        ));
    }
    Ok(TrackedOperationSpec {
        project_id: project.to_owned(),
        branch_id: Some(branch_id),
        operation,
        request,
        previous_lifecycle: Some(branch.state.to_string()),
        resource_keys,
        cancellable,
    })
}

fn operation_error_code(message: &str) -> String {
    let candidate = message.split(':').next().unwrap_or_default().trim();
    if !candidate.is_empty()
        && candidate
            .chars()
            .all(|value| value.is_ascii_uppercase() || value.is_ascii_digit() || value == '_')
    {
        candidate.to_owned()
    } else {
        "OPERATION_FAILED".to_owned()
    }
}

fn operation_error_is_retryable(error_code: &str) -> bool {
    matches!(
        error_code,
        "ENVIRONMENT_BLOCKED"
            | "GUEST_CONTROL_UNAVAILABLE"
            | "HOST_MEMORY_BLOCKED"
            | "OPERATION_TIMEOUT"
            | "TRANSPORT_UNAVAILABLE"
    )
}

fn operation_failure_safe_state(error_code: &str) -> &'static str {
    match error_code {
        "BRANCH_RESUME_REQUIRED" => "NO_VM_OR_GUEST_SIDE_EFFECT_STARTED",
        _ => "CHECK_STATUS_BEFORE_RETRY",
    }
}

fn operation_failure_next_actions(
    error_code: &str,
    operation_id: &str,
    project: &str,
    branch_id: Option<&str>,
) -> Value {
    let mut actions = vec![
        format!("winbranch operation show {operation_id}"),
        format!("winbranch status --project {project} --json"),
    ];
    if error_code == "BRANCH_RESUME_REQUIRED"
        && let Some(branch_id) = branch_id
    {
        actions.push(format!(
            "winbranch branch resume {branch_id} --project {project}"
        ));
    }
    json!(actions)
}

fn watch_operation(
    store: &StateStore,
    operation_id: &str,
    interval: std::time::Duration,
    timeout: Option<std::time::Duration>,
) -> Result<Value> {
    let started = std::time::Instant::now();
    loop {
        let operation = store
            .operation(operation_id)?
            .ok_or_else(|| anyhow::anyhow!("operation {operation_id:?} does not exist"))?;
        let terminal = matches!(
            operation.status,
            OperationStatus::Succeeded | OperationStatus::Failed | OperationStatus::Interrupted
        );
        let timed_out = timeout.is_some_and(|limit| started.elapsed() >= limit);
        if terminal || timed_out {
            return Ok(json!({
                "operation": operation,
                "resource_locks": store.operation_resource_locks(operation_id)?,
                "timed_out": timed_out,
            }));
        }
        std::thread::sleep(interval);
    }
}

fn cancel_operation(
    store: &StateStore,
    operation_id: &str,
    host_context: &HostProcessContext,
) -> Result<Value> {
    let operation = store
        .operation(operation_id)?
        .ok_or_else(|| anyhow::anyhow!("operation {operation_id:?} does not exist"))?;
    ensure_operation_owner_context(&operation, host_context)?;
    store.request_operation_cancel(operation_id)?;
    Ok(json!({
        "operation": store.operation(operation_id)?,
        "resource_locks": store.operation_resource_locks(operation_id)?,
        "message": "cancellation requested; the owner will stop at the next persisted safe checkpoint",
    }))
}

fn recover_operation(
    store: &StateStore,
    operation_id: &str,
    host_context: &HostProcessContext,
    stale_after: std::time::Duration,
) -> Result<Value> {
    let operation = store
        .operation(operation_id)?
        .ok_or_else(|| anyhow::anyhow!("operation {operation_id:?} does not exist"))?;
    ensure_operation_owner_context(&operation, host_context)?;
    if !matches!(
        operation.status,
        OperationStatus::Running | OperationStatus::CancelRequested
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

fn resume_operation(
    orchestrator: &NativeOrchestrator,
    operation_id: &str,
    host_context: &HostProcessContext,
) -> Result<Value> {
    let source = orchestrator
        .store()
        .operation(operation_id)?
        .ok_or_else(|| anyhow::anyhow!("operation {operation_id:?} does not exist"))?;
    ensure_operation_owner_context(&source, host_context)?;
    if !matches!(
        source.status,
        OperationStatus::Failed | OperationStatus::Interrupted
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
            "operation type {:?} is not resumable; base/branch creation and snapshot create/checkout/verify/reconcile/delete/clone/backup are supported",
            source.operation
        );
    };
    Ok(json!({
        "resumed_from_operation_id": operation_id,
        "source_checkpoint": source.checkpoint,
        "result": result,
    }))
}

fn ensure_operation_owner_context(
    operation: &winbranch_state::OperationRecord,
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

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
struct HostProcessContext {
    username: String,
    user_sid: String,
    integrity_level: String,
    integrity_rid: u32,
    elevated: bool,
    process_started_at: u64,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(tag = "state", rename_all = "SCREAMING_SNAKE_CASE")]
enum OwnerProcessProbe {
    Alive { process_started_at: u64 },
    NotRunning,
    Inaccessible { os_error: u32 },
}

struct CtrlCCancelRelay {
    stop: Sender<()>,
    worker: Option<JoinHandle<()>>,
}

impl CtrlCCancelRelay {
    fn spawn(database_path: &Path, operation_id: String) -> Result<Self> {
        let store = StateStore::open(database_path)?;
        let (stop, receiver) = mpsc::channel();
        let worker =
            std::thread::spawn(move || {
                loop {
                    match receiver.recv_timeout(std::time::Duration::from_millis(200)) {
                        Ok(()) | Err(RecvTimeoutError::Disconnected) => return,
                        Err(RecvTimeoutError::Timeout) => {
                            if CTRL_C_COUNT.load(Ordering::SeqCst) == 0 {
                                continue;
                            }
                            if store.request_operation_cancel(&operation_id).is_ok() {
                                return;
                            }
                            if store.operation(&operation_id).ok().flatten().is_none_or(
                                |operation| {
                                    !matches!(
                                        operation.status,
                                        OperationStatus::Running | OperationStatus::CancelRequested
                                    )
                                },
                            ) {
                                return;
                            }
                        }
                    }
                }
            });
        Ok(Self {
            stop,
            worker: Some(worker),
        })
    }

    fn stop(&mut self) {
        let _ = self.stop.send(());
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

#[cfg(windows)]
unsafe extern "system" fn console_ctrl_handler(control_type: u32) -> i32 {
    if !matches!(control_type, CTRL_C_EVENT | CTRL_BREAK_EVENT) {
        return 0;
    }
    let count = CTRL_C_COUNT.fetch_add(1, Ordering::SeqCst) + 1;
    if count == 1 { 1 } else { 0 }
}

#[cfg(windows)]
fn set_console_ctrl_handler(enabled: bool) -> Result<()> {
    // SAFETY: the handler only mutates one lock-free atomic and remains a
    // static function for the process lifetime.
    let succeeded =
        unsafe { SetConsoleCtrlHandler(Some(console_ctrl_handler), i32::from(enabled)) };
    if succeeded == 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

#[cfg(not(windows))]
fn set_console_ctrl_handler(_enabled: bool) -> Result<()> {
    Ok(())
}

#[derive(Debug, Serialize)]
struct PrivilegeStatusReport {
    current: HostProcessContext,
    virtualbox_control: &'static str,
    host_debugger_process_control: &'static str,
    external_debugger_connection: &'static str,
}

impl PrivilegeStatusReport {
    fn new(current: HostProcessContext) -> Self {
        Self {
            current,
            virtualbox_control: "NON_ELEVATED_ONLY: ISO, VM, Guest Control, NAT NIC1, and serial UART commands",
            host_debugger_process_control: "ELEVATED_ONLY: debug start and debug stop; these commands never initialize VBoxBackend or start a VM",
            external_debugger_connection: "ELEVATED_MANUAL: use debug connection to print the command, then run the classic debugger yourself",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PrivilegeRequirement {
    Any,
    NonElevatedVirtualBox,
    ElevatedDebugger,
}

fn privilege_requirement(command: &Command) -> PrivilegeRequirement {
    match command {
        Command::Privilege { .. } => PrivilegeRequirement::Any,
        Command::Debug {
            command: DebugCommand::Start { .. } | DebugCommand::Stop { .. },
        } => PrivilegeRequirement::ElevatedDebugger,
        command if command_uses_virtualbox(command) => PrivilegeRequirement::NonElevatedVirtualBox,
        _ => PrivilegeRequirement::Any,
    }
}

fn command_uses_virtualbox(command: &Command) -> bool {
    match command {
        Command::Iso {
            command: IsoCommand::Register { .. } | IsoCommand::Scan,
        }
        | Command::Base {
            command:
                BaseCommand::Create { .. } | BaseCommand::Resume { .. } | BaseCommand::Destroy { .. },
        }
        | Command::Branch { .. }
        | Command::Snapshot {
            command:
                SnapshotCommand::Create { .. }
                | SnapshotCommand::Checkout { .. }
                | SnapshotCommand::Verify { .. }
                | SnapshotCommand::Reconcile { .. }
                | SnapshotCommand::Delete { .. }
                | SnapshotCommand::Test { .. }
                | SnapshotCommand::Backup { .. },
        }
        | Command::Agent { .. }
        | Command::Status { .. }
        | Command::Driver { .. }
        | Command::File { .. }
        | Command::Collect { .. }
        | Command::Destroy { .. }
        | Command::Operation {
            command: OperationCommand::Resume { .. },
        } => true,
        Command::Debug { command } => matches!(
            command,
            DebugCommand::Enable { .. }
                | DebugCommand::Disable { .. }
                | DebugCommand::Status { .. }
        ),
        Command::Privilege { .. }
        | Command::Credential { .. }
        | Command::Iso {
            command: IsoCommand::List | IsoCommand::Inspect { .. },
        }
        | Command::Base {
            command: BaseCommand::Status { .. },
        }
        | Command::Operation {
            command:
                OperationCommand::List { .. }
                | OperationCommand::Show { .. }
                | OperationCommand::Watch { .. }
                | OperationCommand::Cancel { .. }
                | OperationCommand::Recover { .. },
        }
        | Command::Kb { .. }
        | Command::Snapshot {
            command:
                SnapshotCommand::List { live: false, .. }
                | SnapshotCommand::Tree { live: false, .. }
                | SnapshotCommand::Current { live: false, .. }
                | SnapshotCommand::Show { live: false, .. }
                | SnapshotCommand::Protect { .. }
                | SnapshotCommand::Protections { .. }
                | SnapshotCommand::Unprotect { .. }
                | SnapshotCommand::TestRecover { .. },
        }
        | Command::Use { .. }
        | Command::Current => false,
        Command::Snapshot {
            command:
                SnapshotCommand::List { live: true, .. }
                | SnapshotCommand::Tree { live: true, .. }
                | SnapshotCommand::Current { live: true, .. }
                | SnapshotCommand::Show { live: true, .. },
        } => true,
    }
}

fn enforce_privilege_boundary(command: &Command, context: &HostProcessContext) -> Result<()> {
    match privilege_requirement(command) {
        PrivilegeRequirement::Any => Ok(()),
        PrivilegeRequirement::NonElevatedVirtualBox => {
            if context.elevated || context.integrity_rid != 0x2000 {
                bail!(
                    "PRIVILEGE_MISMATCH: this VirtualBox/Guest Control command must run from a normal non-administrator PowerShell (expected medium integrity, current {} integrity for {}). Administrator terminals may create a separate VBoxSVC session and are intentionally rejected",
                    context.integrity_level,
                    context.username
                );
            }
            Ok(())
        }
        PrivilegeRequirement::ElevatedDebugger => {
            if !context.elevated {
                bail!(
                    "PRIVILEGE_REQUIRED: debug start/stop controls the host classic debugger and must run from an Administrator PowerShell. This elevated path never initializes VirtualBox or starts a VM"
                );
            }
            Ok(())
        }
    }
}

#[cfg(windows)]
fn detect_host_process_context() -> Result<HostProcessContext> {
    let username = run_whoami(&[])?;
    let user = run_whoami(&["/user", "/fo", "csv", "/nh"])?;
    let groups = run_whoami(&["/groups", "/fo", "csv", "/nh"])?;
    let user_sid = extract_sid(&user, "S-1-5-")
        .ok_or_else(|| anyhow::anyhow!("whoami did not return the current Windows user SID"))?;
    let integrity_rid = extract_integrity_rid(&groups)
        .ok_or_else(|| anyhow::anyhow!("whoami did not return a mandatory integrity SID"))?;
    let integrity_level = match integrity_rid {
        0x0000 => "untrusted",
        0x1000 => "low",
        0x2000 => "medium",
        0x2100 => "medium-plus",
        0x3000 => "high",
        0x4000 => "system",
        _ => "unknown",
    }
    .to_owned();
    Ok(HostProcessContext {
        username: username.trim().to_owned(),
        user_sid,
        integrity_level,
        integrity_rid,
        elevated: integrity_rid >= 0x3000,
        process_started_at: current_process_started_at()?,
    })
}

#[cfg(windows)]
fn current_process_started_at() -> Result<u64> {
    match probe_owner_process(std::process::id())? {
        OwnerProcessProbe::Alive { process_started_at } => Ok(process_started_at),
        state => bail!("current process identity probe returned {state:?}"),
    }
}

#[cfg(windows)]
fn probe_owner_process(pid: u32) -> Result<OwnerProcessProbe> {
    // SAFETY: the handle is opened read-only for one PID, every successful
    // open is closed, and all FILETIME output buffers are valid for the call.
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            let error = GetLastError();
            return match error {
                ERROR_INVALID_PARAMETER => Ok(OwnerProcessProbe::NotRunning),
                ERROR_ACCESS_DENIED => Ok(OwnerProcessProbe::Inaccessible { os_error: error }),
                _ => Err(std::io::Error::from_raw_os_error(error as i32).into()),
            };
        }
        let mut creation = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        let mut exit = creation;
        let mut kernel = creation;
        let mut user = creation;
        let succeeded = GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user);
        let process_error = (succeeded == 0).then(|| GetLastError());
        let close_result = CloseHandle(handle);
        if let Some(error) = process_error {
            return Err(std::io::Error::from_raw_os_error(error as i32).into());
        }
        if close_result == 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        if exit.dwLowDateTime != 0 || exit.dwHighDateTime != 0 {
            return Ok(OwnerProcessProbe::NotRunning);
        }
        Ok(OwnerProcessProbe::Alive {
            process_started_at: (u64::from(creation.dwHighDateTime) << 32)
                | u64::from(creation.dwLowDateTime),
        })
    }
}

#[cfg(not(windows))]
fn probe_owner_process(_pid: u32) -> Result<OwnerProcessProbe> {
    bail!("ENVIRONMENT_BLOCKED: owner process recovery requires Windows")
}

#[cfg(not(windows))]
fn detect_host_process_context() -> Result<HostProcessContext> {
    bail!("ENVIRONMENT_BLOCKED: WinBranch host privilege detection requires Windows")
}

#[cfg(windows)]
fn run_whoami(arguments: &[&str]) -> Result<String> {
    let output = ProcessCommand::new("whoami.exe")
        .args(arguments)
        .output()
        .context("failed to execute whoami.exe for privilege detection")?;
    if !output.status.success() {
        bail!(
            "whoami.exe privilege detection failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    // `whoami.exe` follows the active Windows console code page rather than
    // guaranteeing UTF-8.  WinBranch parses only ASCII SID tokens from the
    // localized CSV output, so a lossy owned conversion is both sufficient
    // and independent of the host language.
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

fn extract_sid(value: &str, prefix: &str) -> Option<String> {
    value
        .split(|character: char| !(character.is_ascii_alphanumeric() || character == '-'))
        .find(|part| part.starts_with(prefix))
        .map(str::to_owned)
}

fn extract_integrity_rid(value: &str) -> Option<u32> {
    value
        .split(|character: char| !(character.is_ascii_alphanumeric() || character == '-'))
        .filter_map(|part| part.strip_prefix("S-1-16-"))
        .filter_map(|rid| rid.parse::<u32>().ok())
        .max()
}

fn absolute(path: &Path) -> Result<PathBuf> {
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        Ok(env::current_dir()?.join(path))
    }
}

fn print<T: Serialize>(value: &T) -> Result<()> {
    let value = serde_json::to_value(value)?;
    if !JSON_OUTPUT.load(Ordering::Relaxed)
        && let Some(summary) = human_summary(&value)
    {
        println!("{summary}");
    } else {
        println!("{}", serde_json::to_string_pretty(&value)?);
    }
    Ok(())
}

#[derive(Debug, Clone, Copy)]
enum SnapshotViewKind {
    List,
    Tree,
    Current,
}

fn print_snapshot_view<T: Serialize>(value: &T, kind: SnapshotViewKind) -> Result<()> {
    let value = serde_json::to_value(value)?;
    if JSON_OUTPUT.load(Ordering::Relaxed) {
        println!("{}", serde_json::to_string_pretty(&value)?);
    } else {
        println!("{}", snapshot_view_summary(&value, kind)?);
    }
    Ok(())
}

fn print_snapshot_show(value: &Value) -> Result<()> {
    if JSON_OUTPUT.load(Ordering::Relaxed) {
        println!("{}", serde_json::to_string_pretty(value)?);
    } else {
        println!("{}", snapshot_show_summary(value)?);
    }
    Ok(())
}

fn snapshot_view_summary(value: &Value, kind: SnapshotViewKind) -> Result<String> {
    let object = value
        .as_object()
        .ok_or_else(|| anyhow::anyhow!("snapshot view is not an object"))?;
    let snapshots = object
        .get("stored_snapshots")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow::anyhow!("snapshot view omitted stored_snapshots"))?;
    let active_snapshots = snapshots
        .iter()
        .filter(|snapshot| string_at(snapshot.get("availability"), "AVAILABLE") != "DELETED")
        .cloned()
        .collect::<Vec<_>>();
    let deleted_tombstones = snapshots.len().saturating_sub(active_snapshots.len());
    let project = string_at(object.get("project"), "-");
    let branch = string_at(object.get("branch_id"), "-");
    let source = string_at(object.get("source"), "unknown");
    let classification = string_at(object.get("classification"), "UNKNOWN");
    let working = object.get("working_node").and_then(Value::as_object);
    let current = working
        .and_then(|value| value.get("current_snapshot_uuid"))
        .and_then(Value::as_str);
    let mut lines = vec![format!(
        "Snapshot {}  project={}  branch={}  source={}  classification={}",
        match kind {
            SnapshotViewKind::List => "list",
            SnapshotViewKind::Tree => "tree",
            SnapshotViewKind::Current => "current",
        },
        project,
        branch,
        source,
        classification,
    )];

    match kind {
        SnapshotViewKind::List => {
            lines.push(format!("Available snapshots: {}", active_snapshots.len()));
            if active_snapshots.is_empty() {
                lines.push("  (none)".to_owned());
            }
            for snapshot in &active_snapshots {
                let uuid = string_at(snapshot.get("snapshot_uuid"), "?");
                let marker = if Some(uuid) == current { "*" } else { " " };
                lines.push(format!(
                    "{marker} {:12}  {:<24} role={:<17} state={}",
                    short_id(uuid),
                    string_at(snapshot.get("name"), "?"),
                    string_at(snapshot.get("role"), "?"),
                    string_at(snapshot.get("availability"), "?"),
                ));
            }
            lines.push("* current snapshot".to_owned());
            if deleted_tombstones > 0 {
                lines.push(format!(
                    "Deleted tombstones: {deleted_tombstones} (audit-only; inspect with --json or snapshot show)"
                ));
            }
        }
        SnapshotViewKind::Tree => {
            lines.push("Topology:".to_owned());
            render_snapshot_tree(&active_snapshots, current, &mut lines);
            lines.push(format!(
                "Working: current={} modified={} power={} fingerprint={}",
                current.map(short_id).unwrap_or("-"),
                working
                    .and_then(|value| value.get("modified"))
                    .and_then(Value::as_bool)
                    .map_or("unknown", |value| if value { "true" } else { "false" }),
                working
                    .and_then(|value| value.get("power_state"))
                    .and_then(Value::as_str)
                    .unwrap_or("unknown"),
                working
                    .and_then(|value| value.get("working_fingerprint"))
                    .and_then(Value::as_str)
                    .map(short_id)
                    .unwrap_or("-"),
            ));
            if deleted_tombstones > 0 {
                lines.push(format!(
                    "Audit-only deleted tombstones: {deleted_tombstones}"
                ));
            }
        }
        SnapshotViewKind::Current => {
            let current_snapshot = current.and_then(|uuid| {
                active_snapshots.iter().find(|snapshot| {
                    snapshot.get("snapshot_uuid").and_then(Value::as_str) == Some(uuid)
                })
            });
            lines.push(format!(
                "Current snapshot: {}  name={}  working-modified={}  power={}",
                current.map(short_id).unwrap_or("-"),
                current_snapshot
                    .map(|snapshot| string_at(snapshot.get("name"), "?"))
                    .unwrap_or("-"),
                working
                    .and_then(|value| value.get("modified"))
                    .and_then(Value::as_bool)
                    .map_or("unknown", |value| if value { "true" } else { "false" }),
                working
                    .and_then(|value| value.get("power_state"))
                    .and_then(Value::as_str)
                    .unwrap_or("unknown"),
            ));
            if let Some(materialization) = object
                .get("current_materialization")
                .and_then(Value::as_object)
            {
                let assurance = materialization_assurance_value(materialization);
                lines.push(format!(
                    "Materialization: {}  origin={}  state={}  assurance={}  age={}",
                    short_id(string_at(materialization.get("materialization_id"), "?")),
                    string_at(materialization.get("origin"), "?"),
                    string_at(materialization.get("verification_state"), "?"),
                    assurance,
                    operation_age_summary(materialization.get("created_at")),
                ));
                for action in materialization_next_actions_value(project, branch, materialization) {
                    lines.push(format!("Next: {action}"));
                }
            } else {
                lines.push("Materialization: (none)".to_owned());
            }
        }
    }
    lines.push("Use --json for complete UUIDs, topology, evidence and receipts.".to_owned());
    Ok(lines.join("\n"))
}

fn snapshot_show_summary(value: &Value) -> Result<String> {
    let snapshot = value
        .get("snapshot")
        .and_then(Value::as_object)
        .ok_or_else(|| anyhow::anyhow!("snapshot show response omitted snapshot"))?;
    let context = value
        .get("context")
        .and_then(Value::as_object)
        .ok_or_else(|| anyhow::anyhow!("snapshot show response omitted context"))?;
    let blockers = value.get("blockers").and_then(Value::as_object);
    let working = context.get("working_node").and_then(Value::as_object);
    let current = working
        .and_then(|value| value.get("current_snapshot_uuid"))
        .and_then(Value::as_str);
    let uuid = string_at(snapshot.get("snapshot_uuid"), "?");
    let mut lines = vec![
        format!(
            "Snapshot  project={}  branch={}",
            string_at(context.get("project"), "-"),
            string_at(context.get("branch_id"), "-"),
        ),
        format!("Name: {}", string_at(snapshot.get("name"), "?")),
        format!("UUID: {uuid}"),
        format!(
            "Parent: {}",
            string_at(snapshot.get("parent_snapshot_uuid"), "root")
        ),
        format!(
            "Role / availability: {} / {}",
            string_at(snapshot.get("role"), "?"),
            string_at(snapshot.get("availability"), "?"),
        ),
        format!(
            "Current: {}",
            if current == Some(uuid) { "yes" } else { "no" }
        ),
        format!(
            "Created: {}  operation={}",
            string_at(snapshot.get("created_at"), "?"),
            string_at(snapshot.get("created_operation_id"), "?"),
        ),
    ];
    let protections = blockers
        .and_then(|value| value.get("protection_reasons"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let edges = blockers
        .and_then(|value| value.get("active_linked_clone_edges"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    lines.push(format!(
        "Delete blockers: protections={} linked-clones={}",
        protections.len(),
        edges.len()
    ));
    for blocker in protections.iter().filter_map(Value::as_str) {
        lines.push(format!("  Protection: {blocker}"));
    }
    for edge in edges.iter().filter_map(Value::as_str) {
        lines.push(format!("  Linked clone: {edge}"));
    }
    lines.push("Use --json for captured state, attachment chains and full context.".to_owned());
    Ok(lines.join("\n"))
}

fn render_snapshot_tree(snapshots: &[Value], current: Option<&str>, lines: &mut Vec<String>) {
    if snapshots.is_empty() {
        lines.push("  (none)".to_owned());
        return;
    }
    let known = snapshots
        .iter()
        .filter_map(|snapshot| {
            snapshot
                .get("snapshot_uuid")
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .collect::<HashSet<_>>();
    let mut roots = snapshots
        .iter()
        .filter(|snapshot| {
            snapshot
                .get("parent_snapshot_uuid")
                .and_then(Value::as_str)
                .is_none_or(|parent| !known.contains(parent))
        })
        .collect::<Vec<_>>();
    roots.sort_by_key(|snapshot| string_at(snapshot.get("name"), "").to_owned());
    let mut visited = HashSet::new();
    let root_count = roots.len();
    for (index, root) in roots.into_iter().enumerate() {
        render_snapshot_tree_node(
            root,
            snapshots,
            current,
            "",
            index + 1 == root_count,
            &mut visited,
            lines,
        );
    }
    for snapshot in snapshots {
        let uuid = string_at(snapshot.get("snapshot_uuid"), "?");
        if !visited.contains(uuid) {
            lines.push(format!(
                "  ! {} ({}) [cycle/orphan]",
                string_at(snapshot.get("name"), "?"),
                short_id(uuid)
            ));
        }
    }
}

fn render_snapshot_tree_node(
    snapshot: &Value,
    snapshots: &[Value],
    current: Option<&str>,
    prefix: &str,
    last: bool,
    visited: &mut HashSet<String>,
    lines: &mut Vec<String>,
) {
    let uuid = string_at(snapshot.get("snapshot_uuid"), "?");
    if !visited.insert(uuid.to_owned()) {
        return;
    }
    let connector = if last { "\\--" } else { "|--" };
    let marker = if current == Some(uuid) {
        " *current"
    } else {
        ""
    };
    lines.push(format!(
        "{prefix}{connector} {} ({}) [{}]{}",
        string_at(snapshot.get("name"), "?"),
        short_id(uuid),
        string_at(snapshot.get("availability"), "?"),
        marker,
    ));
    let mut children = snapshots
        .iter()
        .filter(|candidate| {
            candidate
                .get("parent_snapshot_uuid")
                .and_then(Value::as_str)
                == Some(uuid)
        })
        .collect::<Vec<_>>();
    children.sort_by_key(|child| string_at(child.get("name"), "").to_owned());
    let child_prefix = format!("{prefix}{}", if last { "   " } else { "|  " });
    let child_count = children.len();
    for (index, child) in children.into_iter().enumerate() {
        render_snapshot_tree_node(
            child,
            snapshots,
            current,
            &child_prefix,
            index + 1 == child_count,
            visited,
            lines,
        );
    }
}

fn materialization_assurance_value(
    materialization: &serde_json::Map<String, Value>,
) -> &'static str {
    match string_at(materialization.get("verification_state"), "UNKNOWN") {
        "PENDING" => "UNVERIFIED",
        "DRIFTED" => "DRIFTED",
        "VERIFIED" => materialization
            .get("latest_verification_evidence")
            .and_then(verified_assurance_from_evidence_value)
            .unwrap_or(
                if string_at(materialization.get("origin"), "") == "CAPTURE" {
                    "CAPTURED_CURRENT_STATE"
                } else {
                    "VERIFIED_UNSPECIFIED"
                },
            ),
        _ => "UNKNOWN",
    }
}

fn verified_assurance_from_evidence_value(evidence: &Value) -> Option<&'static str> {
    match evidence.get("assurance").and_then(Value::as_str) {
        Some("GUEST_START_AND_RETURN") => return Some("GUEST_START_AND_RETURN"),
        Some("COLD_STRUCTURAL") => return Some("COLD_STRUCTURAL"),
        _ => {}
    }
    match evidence
        .get("guest")
        .and_then(|guest| guest.get("mode"))
        .and_then(Value::as_str)
    {
        Some("start-and-return") => return Some("GUEST_START_AND_RETURN"),
        Some("cold-structural") | Some("not-requested") => return Some("COLD_STRUCTURAL"),
        Some(_) => return Some("VERIFIED_OTHER"),
        None => {}
    }
    let identity = evidence.get("identity_verification");
    if identity
        .and_then(|value| value.get("matched"))
        .and_then(Value::as_bool)
        == Some(true)
        || evidence
            .get("expected_state_verification")
            .and_then(|value| value.get("matched"))
            .and_then(Value::as_bool)
            == Some(true)
    {
        return Some("GUEST_START_AND_RETURN");
    }
    if identity
        .and_then(|value| value.get("mode"))
        .and_then(Value::as_str)
        == Some("not-requested")
    {
        return Some("COLD_STRUCTURAL");
    }
    None
}

fn materialization_next_actions_value(
    project: &str,
    branch: &str,
    materialization: &serde_json::Map<String, Value>,
) -> Vec<String> {
    match string_at(materialization.get("verification_state"), "UNKNOWN") {
        "PENDING" => vec![format!(
            "winbranch snapshot verify --branch {branch}{} --project {project}",
            if string_at(materialization.get("origin"), "") == "CLONE" {
                " --start-and-return"
            } else {
                ""
            }
        )],
        "DRIFTED" => vec![
            format!("winbranch snapshot current --branch {branch} --project {project} --live"),
            format!("winbranch snapshot reconcile --branch {branch} --project {project}"),
        ],
        _ => Vec::new(),
    }
}

fn short_id(value: &str) -> &str {
    value.get(..value.len().min(12)).unwrap_or(value)
}

fn snapshot_operation_summary(object: &serde_json::Map<String, Value>) -> Option<String> {
    if object.contains_key("target_snapshot_uuid")
        && object.contains_key("working_state_modified")
        && object.contains_key("plan_hash")
    {
        let modified = object
            .get("working_state_modified")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let mut lines = vec![
            "Snapshot checkout plan (no changes made)".to_owned(),
            format!(
                "Project / branch: {} / {}",
                string_at(object.get("project"), "-"),
                string_at(object.get("branch_id"), "-")
            ),
            format!(
                "Target snapshot: {}",
                string_at(object.get("target_snapshot_uuid"), "-")
            ),
            format!(
                "Current snapshot: {}",
                string_at(object.get("current_snapshot_uuid"), "-")
            ),
            format!("Working state modified: {modified}"),
            format!(
                "Preserve as: {}",
                string_at(object.get("preserve_current_as"), "-")
            ),
            format!(
                "Discard working state: {}",
                object
                    .get("discard_working_state")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
            ),
            format!("Plan hash: {}", string_at(object.get("plan_hash"), "-")),
        ];
        if modified
            && object.get("preserve_current_as").is_none_or(Value::is_null)
            && !object
                .get("discard_working_state")
                .and_then(Value::as_bool)
                .unwrap_or(false)
        {
            lines.push(
                "Blocked: choose --preserve-current-as NAME or --discard-working-state.".to_owned(),
            );
        } else {
            let checkout_choice = object
                .get("preserve_current_as")
                .and_then(Value::as_str)
                .map(|name| format!(" --preserve-current-as {name}"))
                .unwrap_or_else(|| {
                    if object
                        .get("discard_working_state")
                        .and_then(Value::as_bool)
                        .unwrap_or(false)
                    {
                        " --discard-working-state".to_owned()
                    } else {
                        String::new()
                    }
                });
            lines.push(format!(
                "Next: winbranch snapshot checkout {} --branch {}{} --confirm-plan {} --project {}",
                string_at(object.get("target_snapshot_uuid"), "<SNAPSHOT>"),
                string_at(object.get("branch_id"), "<BRANCH>"),
                checkout_choice,
                string_at(object.get("plan_hash"), "<HASH>"),
                string_at(object.get("project"), "<PROJECT>")
            ));
        }
        lines.push("Use --json for disk headroom and the complete fingerprint binding.".to_owned());
        return Some(lines.join("\n"));
    }

    if object.contains_key("snapshot_uuid")
        && object.contains_key("user_protection_present")
        && object.contains_key("plan_hash")
    {
        let present = object
            .get("user_protection_present")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let mut lines = vec![
            "Snapshot unprotect plan (no changes made)".to_owned(),
            format!(
                "Project / branch: {} / {}",
                string_at(object.get("project"), "-"),
                string_at(object.get("branch_id"), "-")
            ),
            format!("Snapshot: {}", string_at(object.get("snapshot_uuid"), "-")),
            format!("USER protection present: {present}"),
            format!("Plan hash: {}", string_at(object.get("plan_hash"), "-")),
        ];
        append_snapshot_blockers(&mut lines, object.get("blockers"));
        if present {
            lines.push(format!(
                "Next: winbranch snapshot unprotect {} --branch {} --confirm-plan {} --project {}",
                string_at(object.get("snapshot_uuid"), "<SNAPSHOT>"),
                string_at(object.get("branch_id"), "<BRANCH>"),
                string_at(object.get("plan_hash"), "<HASH>"),
                string_at(object.get("project"), "<PROJECT>")
            ));
        } else {
            lines.push(
                "No change is authorized: this snapshot has no unscoped USER protection."
                    .to_owned(),
            );
        }
        lines.push(
            "ROLE, CLONE_DEPENDENCY and BACKUP_REQUIRED protections are never removed here."
                .to_owned(),
        );
        return Some(lines.join("\n"));
    }

    if object.contains_key("target")
        && object.contains_key("blockers")
        && object.contains_key("working_fingerprint")
        && object.contains_key("plan_hash")
        && !object.contains_key("receipt")
    {
        let target = object.get("target").and_then(Value::as_object)?;
        let mut lines = vec![
            "Snapshot delete plan (no changes made)".to_owned(),
            format!(
                "Project / branch: {} / {}",
                string_at(object.get("project"), "-"),
                string_at(object.get("branch_id"), "-")
            ),
            format!(
                "Target: {} ({})",
                string_at(target.get("name"), "?"),
                string_at(target.get("snapshot_uuid"), "?")
            ),
            format!("Plan hash: {}", string_at(object.get("plan_hash"), "-")),
        ];
        append_snapshot_blockers(&mut lines, object.get("blockers"));
        let blocked = object
            .get("blockers")
            .and_then(Value::as_object)
            .is_some_and(|blockers| {
                blockers
                    .get("protection_reasons")
                    .and_then(Value::as_array)
                    .is_some_and(|values| !values.is_empty())
                    || blockers
                        .get("active_linked_clone_edges")
                        .and_then(Value::as_array)
                        .is_some_and(|values| !values.is_empty())
            });
        if !blocked {
            lines.push(format!(
                "Next: winbranch snapshot delete {} --branch {} --confirm-plan {} --project {}",
                string_at(target.get("snapshot_uuid"), "<SNAPSHOT>"),
                string_at(object.get("branch_id"), "<BRANCH>"),
                string_at(object.get("plan_hash"), "<HASH>"),
                string_at(object.get("project"), "<PROJECT>")
            ));
        }
        lines.push("Use --json for disk headroom and the complete fingerprint binding.".to_owned());
        return Some(lines.join("\n"));
    }

    if object.contains_key("snapshot")
        && object.contains_key("blockers")
        && !object.contains_key("receipt")
        && !object.contains_key("context")
    {
        let snapshot = object.get("snapshot").and_then(Value::as_object)?;
        let mut lines = vec![
            "Snapshot protections".to_owned(),
            format!(
                "Project / branch: {} / {}",
                string_at(object.get("project"), "-"),
                string_at(object.get("branch_id"), "-")
            ),
            format!(
                "Snapshot: {} ({})",
                string_at(snapshot.get("name"), "?"),
                string_at(snapshot.get("snapshot_uuid"), "?")
            ),
        ];
        append_snapshot_blockers(&mut lines, object.get("blockers"));
        lines.push(
            "Only an unscoped USER reason can be removed with snapshot unprotect.".to_owned(),
        );
        return Some(lines.join("\n"));
    }

    if object.contains_key("observation")
        && object.contains_key("classification")
        && object.contains_key("drift")
        && !object.contains_key("receipt")
    {
        let drift = object.get("drift").and_then(Value::as_array);
        let mut lines = vec![
            "Snapshot reconcile result".to_owned(),
            format!(
                "Project / branch: {} / {}",
                string_at(object.get("project"), "-"),
                string_at(object.get("branch_id"), "-")
            ),
            format!(
                "Classification: {}",
                string_at(object.get("classification"), "UNKNOWN")
            ),
            format!(
                "Persisted observation: yes  drift entries={}",
                drift.map_or(0, Vec::len)
            ),
            "Automatic adoption, restore and deletion: none".to_owned(),
        ];
        if object
            .get("materialization")
            .and_then(Value::as_object)
            .is_some()
        {
            lines.push(
                "Materialization evidence was updated from the persisted observation.".to_owned(),
            );
        }
        if let Some(recovery) = object.get("recovery").filter(|value| !value.is_null()) {
            lines.push(format!("Recovery: {recovery}"));
        }
        lines.push("Use --json for complete drift and observation evidence.".to_owned());
        return Some(lines.join("\n"));
    }

    let receipt = object.get("receipt").and_then(Value::as_object)?;
    let snapshot_related = object.contains_key("snapshot")
        || object.contains_key("target")
        || object.contains_key("materialization")
        || object.contains_key("backup")
        || object.contains_key("test_run")
        || object.contains_key("source_snapshot")
        || object.contains_key("plan");
    if !snapshot_related {
        return None;
    }
    let plan = object.get("plan").and_then(Value::as_object);
    let project = string_at(
        object
            .get("project")
            .or_else(|| plan.and_then(|value| value.get("project"))),
        "-",
    );
    let branch = string_at(
        object
            .get("branch_id")
            .or_else(|| object.get("source_branch_id"))
            .or_else(|| plan.and_then(|value| value.get("branch_id")))
            .or_else(|| {
                object
                    .get("backup")
                    .and_then(|value| value.get("branch_instance_id"))
            }),
        "-",
    );
    let operation = if object.contains_key("preserved_snapshot") {
        "checkout"
    } else if object.contains_key("materialized_lifecycle") {
        "verify"
    } else if object.contains_key("delete") {
        "delete"
    } else if object.contains_key("removed_reason") {
        "unprotect"
    } else if object.contains_key("blockers") && object.contains_key("snapshot") {
        "protect"
    } else if object.contains_key("destination_root") {
        "backup create"
    } else if object.contains_key("files_verified") {
        "backup verify"
    } else if object.contains_key("test_run") {
        "test"
    } else if object.contains_key("source_snapshot") {
        "clone"
    } else {
        "create"
    };
    let mut lines = vec![
        format!("Snapshot {operation} result"),
        format!("Project / branch: {project} / {branch}"),
        format!(
            "Outcome: {}  status={}",
            string_at(receipt.get("outcome"), "?"),
            string_at(receipt.get("subject_status"), "?")
        ),
        format!(
            "Operation / receipt: {} / {}",
            string_at(receipt.get("operation_id"), "?"),
            string_at(receipt.get("receipt_id"), "?")
        ),
    ];
    if let Some(plan_hash) = receipt.get("plan_hash").and_then(Value::as_str) {
        lines.push(format!("Plan hash: {plan_hash}"));
    }
    if let Some(snapshot) = object.get("snapshot").and_then(Value::as_object) {
        lines.push(format!(
            "Snapshot: {} ({})",
            string_at(snapshot.get("name"), "?"),
            string_at(snapshot.get("snapshot_uuid"), "?")
        ));
    } else if let Some(target) = object.get("target").and_then(Value::as_object) {
        lines.push(format!(
            "Target: {} ({})",
            string_at(target.get("name"), "?"),
            string_at(target.get("snapshot_uuid"), "?")
        ));
    } else if let Some(snapshot_uuid) = object.get("snapshot_uuid").and_then(Value::as_str) {
        lines.push(format!("Snapshot: {snapshot_uuid}"));
    }
    if let Some(source_snapshot) = object.get("source_snapshot").and_then(Value::as_object) {
        lines.push(format!(
            "Source snapshot: {} ({})",
            string_at(source_snapshot.get("name"), "?"),
            string_at(source_snapshot.get("snapshot_uuid"), "?")
        ));
        lines.push(format!(
            "Target branch: {}  mode={}",
            string_at(object.get("target_branch_id"), "?"),
            string_at(object.get("mode"), "?")
        ));
    }
    if let Some(materialization) = object.get("materialization").and_then(Value::as_object) {
        lines.push(format!(
            "Materialization: {}  origin={}  state={}  assurance={}",
            short_id(string_at(materialization.get("materialization_id"), "?")),
            string_at(materialization.get("origin"), "?"),
            string_at(materialization.get("verification_state"), "?"),
            materialization_assurance_value(materialization),
        ));
    }
    if object.contains_key("materialized_lifecycle")
        && let Some(evidence) = object.get("evidence")
    {
        let guest_mode = evidence
            .get("guest")
            .and_then(|value| value.get("mode"))
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let returned = evidence
            .get("guest")
            .and_then(|value| value.get("returned_state"));
        lines.push(format!(
            "Verification: mode={guest_mode}  final-power={}",
            returned.map_or("PoweredOff (structural contract)", |value| live_state(
                Some(value)
            ))
        ));
        lines.push(format!(
            "Materialized lifecycle: {}",
            string_at(object.get("materialized_lifecycle"), "?")
        ));
    }
    if let Some(blockers) = object
        .get("blockers")
        .or_else(|| object.get("plan").and_then(|value| value.get("blockers")))
    {
        append_snapshot_blockers(&mut lines, Some(blockers));
    }
    if let Some(backup) = object.get("backup").and_then(Value::as_object) {
        lines.push(format!(
            "Backup: {}  verified={}",
            string_at(backup.get("backup_id"), "?"),
            backup
                .get("verified_at")
                .is_some_and(|value| !value.is_null())
        ));
        if let Some(manifest) = backup.get("manifest").and_then(Value::as_object) {
            lines.push(format!(
                "Failure domains: path={}  source-volume={}  destination-volume={}",
                string_at(
                    manifest.get("destination_failure_domain"),
                    string_at(backup.get("destination_failure_domain"), "?")
                ),
                string_at(manifest.get("source_volume_failure_domain"), "?"),
                string_at(manifest.get("destination_volume_failure_domain"), "?"),
            ));
            let separated = manifest
                .get("physical_volume_separation")
                .and_then(Value::as_bool);
            lines.push(format!(
                "Physical volume separation: {}",
                separated.map_or("unknown", |value| if value { "yes" } else { "NO" })
            ));
            lines.push(format!(
                "Preserved cold backup VM: {}",
                string_at(manifest.get("backup_machine_id"), "?")
            ));
            if separated == Some(false) {
                lines.push(
                    "Warning: path isolation exists, but device-level failure isolation is not claimed."
                        .to_owned(),
                );
            }
        }
    }
    append_receipt_messages(&mut lines, "Warning", receipt.get("warnings"));
    if operation == "checkout" {
        lines.push("Use --json for complete evidence, changes and receipt hashes.".to_owned());
        lines.push(
            "Materialization gate: PENDING; guest-dependent commands remain blocked.".to_owned(),
        );
        append_receipt_messages(&mut lines, "Next", receipt.get("next_actions"));
    } else {
        append_receipt_messages(&mut lines, "Next", receipt.get("next_actions"));
        lines.push("Use --json for complete evidence, changes and receipt hashes.".to_owned());
    }
    Some(lines.join("\n"))
}

fn append_snapshot_blockers(lines: &mut Vec<String>, blockers: Option<&Value>) {
    let blockers = blockers.and_then(Value::as_object);
    let protections = blockers
        .and_then(|value| value.get("protection_reasons"))
        .and_then(Value::as_array);
    let edges = blockers
        .and_then(|value| value.get("active_linked_clone_edges"))
        .and_then(Value::as_array);
    lines.push(format!(
        "Delete blockers: protections={} linked-clones={}",
        protections.map_or(0, Vec::len),
        edges.map_or(0, Vec::len)
    ));
    for protection in protections.into_iter().flatten().filter_map(Value::as_str) {
        lines.push(format!("  Protection: {protection}"));
    }
    for edge in edges.into_iter().flatten().filter_map(Value::as_str) {
        lines.push(format!("  Linked clone: {edge}"));
    }
}

fn append_receipt_messages(lines: &mut Vec<String>, label: &str, value: Option<&Value>) {
    if let Some(values) = value.and_then(Value::as_array) {
        for value in values {
            if let Some(message) = value.as_str() {
                lines.push(format!("{label}: {message}"));
            } else if !value.is_null() {
                lines.push(format!("{label}: {value}"));
            }
        }
    }
}

fn human_summary(value: &serde_json::Value) -> Option<String> {
    let object = value.as_object()?;
    if let Some(windows) = object.get("windows").and_then(serde_json::Value::as_object)
        && object.contains_key("branch_id")
        && object.contains_key("identity")
    {
        let live = object
            .get("live")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        let mut lines = vec![
            format!("Project: {}", string_at(object.get("project"), "-")),
            format!("Branch: {}", string_at(object.get("branch_id"), "-")),
            format!(
                "Windows: {}",
                string_at(
                    windows.get("caption"),
                    string_at(windows.get("family"), "unknown")
                )
            ),
            format!("Release: {}", string_at(windows.get("release"), "unknown")),
            format!("Build: {}", string_at(windows.get("full_build"), "unknown")),
            format!(
                "Edition / architecture: {} / {}",
                string_at(windows.get("edition"), "unknown"),
                string_at(windows.get("architecture"), "unknown")
            ),
            format!(
                "Installation type: {}",
                string_at(windows.get("installation_type"), "unknown")
            ),
            format!(
                "Source: {} ({})",
                string_at(object.get("source"), "unknown"),
                if live { "live" } else { "stored, not live" }
            ),
            format!("VM state: {}", live_state(object.get("machine_state"))),
            format!(
                "Identity consistency: {}",
                string_at(windows.get("consistency"), "unknown")
            ),
        ];
        if let Some(warnings) = windows
            .get("warnings")
            .and_then(serde_json::Value::as_array)
        {
            for warning in warnings.iter().filter_map(serde_json::Value::as_str) {
                lines.push(format!("Warning: {warning}"));
            }
        }
        if let Some(warning) = object.get("warning").and_then(serde_json::Value::as_str) {
            lines.push(format!("Warning: {warning}"));
        }
        lines.push("Use --json for the complete raw identity and VM UUID.".to_owned());
        return Some(lines.join("\n"));
    }

    if let Some(summary) = snapshot_operation_summary(object) {
        return Some(summary);
    }

    if let Some(snapshots) = object
        .get("stored_snapshots")
        .and_then(serde_json::Value::as_array)
        && object.contains_key("working_node")
        && object.contains_key("branch_instance_id")
    {
        let working = object.get("working_node").and_then(Value::as_object);
        let current = working
            .and_then(|value| value.get("current_snapshot_uuid"))
            .and_then(Value::as_str)
            .unwrap_or("-");
        let mut lines = vec![
            format!("Project: {}", string_at(object.get("project"), "-")),
            format!("Branch: {}", string_at(object.get("branch_id"), "-")),
            format!(
                "Branch instance: {}",
                string_at(object.get("branch_instance_id"), "-")
            ),
            format!("VM UUID: {}", string_at(object.get("vm_uuid"), "-")),
            format!("Source: {}", string_at(object.get("source"), "unknown")),
            format!(
                "Classification: {}",
                string_at(object.get("classification"), "UNKNOWN")
            ),
            format!("Current snapshot UUID: {current}"),
            "Snapshots:".to_owned(),
        ];
        if snapshots.is_empty() {
            lines.push("  (none)".to_owned());
        }
        for snapshot in snapshots {
            let current_marker =
                if snapshot.get("snapshot_uuid").and_then(Value::as_str) == Some(current) {
                    " current"
                } else {
                    ""
                };
            lines.push(format!(
                "  {}  name={}  parent={}  state={}{}",
                string_at(snapshot.get("snapshot_uuid"), "?"),
                string_at(snapshot.get("name"), "?"),
                string_at(snapshot.get("parent_snapshot_uuid"), "root"),
                string_at(snapshot.get("availability"), "unknown"),
                current_marker,
            ));
        }
        lines.push(format!(
            "Working node: modified={} power={} session={} fingerprint={}",
            working
                .and_then(|value| value.get("modified"))
                .and_then(Value::as_bool)
                .map_or("unknown", |value| if value { "true" } else { "false" }),
            working
                .and_then(|value| value.get("power_state"))
                .and_then(Value::as_str)
                .unwrap_or("unknown"),
            working
                .and_then(|value| value.get("session_state_code"))
                .map_or_else(|| "unknown".to_owned(), Value::to_string),
            working
                .and_then(|value| value.get("working_fingerprint"))
                .and_then(Value::as_str)
                .unwrap_or("-"),
        ));
        if let Some(materialization) = object
            .get("current_materialization")
            .and_then(Value::as_object)
        {
            lines.push(format!(
                "Materialization: {}  origin={}  verification={}",
                string_at(materialization.get("materialization_id"), "?"),
                string_at(materialization.get("origin"), "?"),
                string_at(materialization.get("verification_state"), "?"),
            ));
        }
        lines.push(format!(
            "Drift entries: {}",
            drift_count(object.get("drift"))
        ));
        lines
            .push("Use --json for complete topology, attachments, events and receipts.".to_owned());
        return Some(lines.join("\n"));
    }

    if object.contains_key("invocation")
        && object.contains_key("execution_mode")
        && object.contains_key("kb_pending")
        && object.contains_key("branch_id")
    {
        let project = string_at(object.get("project"), "-");
        let branch_id = string_at(object.get("branch_id"), "-");
        let state = string_at(object.get("state"), "unknown");
        let reused = object
            .get("reused")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        let kb_status = object
            .get("kb_state")
            .and_then(|value| value.get("status"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or("-");
        let mut lines = vec![
            format!("Project: {project}"),
            format!("Branch: {branch_id}"),
            format!(
                "Invocation: {} ({})",
                string_at(object.get("invocation"), "unknown"),
                string_at(object.get("execution_mode"), "unknown")
            ),
            format!("Lifecycle: {state}"),
            format!("Resources: {}", if reused { "reused" } else { "created" }),
            format!("VM state: {}", live_state(object.get("machine_state"))),
            format!(
                "KB: {}  status={kb_status}",
                string_at(object.get("requested_kb"), "control")
            ),
            format!(
                "Memory: {}",
                memory_policy_summary(object.get("memory_policy"))
            ),
        ];
        if let Some(warning) = object
            .get("compatibility_warning")
            .and_then(serde_json::Value::as_str)
        {
            lines.push(format!("Warning: {warning}"));
        }
        if state == "NEEDS_USER_ACTION" {
            lines.push(format!(
                "Next: winbranch kb candidates --branch {branch_id} --project {project}"
            ));
        }
        if state != "READY" {
            lines.push(format!(
                "Resume: {}",
                string_at(object.get("recovery_command"), "-")
            ));
        }
        lines.push("Use --json for the complete branch receipt.".to_owned());
        return Some(lines.join("\n"));
    }

    if let (Some(bases), Some(branches)) = (
        object.get("bases").and_then(serde_json::Value::as_array),
        object.get("branches").and_then(serde_json::Value::as_array),
    ) {
        let mut lines = vec![format!(
            "Project: {}",
            string_at(object.get("project"), "-")
        )];
        lines.push(format!(
            "Current branch: {}",
            string_at(object.get("current_branch"), "-")
        ));
        lines.push("Bases:".to_owned());
        if bases.is_empty() {
            lines.push("  (none)".to_owned());
        }
        for base in bases {
            let record = base.get("record")?;
            lines.push(format!(
                "  {}  state={}  vm={}  memory={}  drift={}",
                string_at(record.get("base_id"), "?"),
                string_at(record.get("state"), "?"),
                live_state(base.get("live")),
                memory_policy_summary(base.get("memory_policy")),
                drift_count(base.get("drift"))
            ));
        }
        lines.push("Branches:".to_owned());
        if branches.is_empty() {
            lines.push("  (none)".to_owned());
        }
        for branch in branches {
            let record = branch.get("record")?;
            let kb = string_at(record.get("kb_number"), "control");
            let kb_status = record
                .get("kb_state")
                .and_then(|state| state.get("status"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("-");
            let debug_enabled = branch
                .get("capabilities")
                .and_then(|value| value.get("guest_debug"))
                .and_then(|value| value.get("enabled"))
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            lines.push(format!(
                "  {}  state={}  vm={}  kb={}  kb-status={}  debug={}  memory={}  drift={}",
                string_at(record.get("branch_id"), "?"),
                string_at(record.get("state"), "?"),
                live_state(branch.get("live")),
                kb,
                kb_status,
                if debug_enabled { "enabled" } else { "disabled" },
                memory_policy_summary(branch.get("memory_policy")),
                drift_count(branch.get("drift"))
            ));
            let branch_id = string_at(record.get("branch_id"), "?");
            if let Some(materialization) = branch.get("materialization").and_then(Value::as_object)
                && let Some(materialization_record) =
                    materialization.get("record").and_then(Value::as_object)
            {
                lines.push(format!(
                    "    Materialization: {}  origin={}  state={}  assurance={}  age={}",
                    short_id(string_at(
                        materialization_record.get("materialization_id"),
                        "?"
                    )),
                    string_at(materialization_record.get("origin"), "?"),
                    string_at(materialization_record.get("verification_state"), "?"),
                    string_at(materialization.get("assurance"), "?"),
                    operation_age_summary(materialization_record.get("created_at")),
                ));
                if let Some(next_actions) = materialization
                    .get("next_actions")
                    .and_then(Value::as_array)
                {
                    for action in next_actions.iter().filter_map(Value::as_str) {
                        lines.push(format!("    Next: {action}"));
                    }
                }
            }
            if kb_status == "NEEDS_USER_ACTION" {
                lines.push(format!(
                    "    Next: winbranch kb candidates --branch {branch_id}"
                ));
                lines.push(format!(
                    "    Next: winbranch kb select --branch {branch_id} --guid <GUID>"
                ));
            } else if kb_status == "USER_SELECTED" {
                lines.push(format!("    Next: winbranch branch resume {branch_id}"));
            }
            if let Some(warning) = branch
                .get("lifecycle")
                .and_then(|value| value.get("warning"))
                .and_then(serde_json::Value::as_str)
            {
                lines.push(format!("    Warning: {warning}"));
            }
        }
        if let Some(operations) = object
            .get("operations")
            .and_then(serde_json::Value::as_array)
        {
            let active = operations
                .iter()
                .filter(|operation| {
                    matches!(
                        operation.get("status").and_then(serde_json::Value::as_str),
                        Some("RUNNING" | "CANCEL_REQUESTED")
                    )
                })
                .collect::<Vec<_>>();
            lines.push("Active operations:".to_owned());
            if active.is_empty() {
                lines.push("  (none)".to_owned());
            }
            for operation in active {
                lines.push(format!(
                    "  {}  {}  checkpoint={}  heartbeat={}",
                    string_at(operation.get("operation_id"), "?"),
                    string_at(operation.get("operation"), "?"),
                    string_at(operation.get("checkpoint"), "?"),
                    string_at(operation.get("heartbeat_at"), "?"),
                ));
            }
            if let Some(latest) = operations.first() {
                lines.push(format!(
                    "Latest operation: {}  {}  checkpoint={}  age={}",
                    string_at(latest.get("operation_id"), "?"),
                    string_at(latest.get("status"), "?"),
                    string_at(latest.get("checkpoint"), "?"),
                    operation_age_summary(latest.get("heartbeat_at")),
                ));
                if let Some(error) = latest.get("error_message").and_then(Value::as_str) {
                    lines.push(format!("  Error: {error}"));
                }
                lines.push(format!(
                    "  Safe state: {}  retryable={}",
                    string_at(latest.get("safe_state"), "?"),
                    latest
                        .get("retryable")
                        .and_then(Value::as_bool)
                        .unwrap_or(false)
                ));
                if let Some(next_actions) = latest.get("next_actions").and_then(Value::as_array) {
                    for action in next_actions.iter().filter_map(Value::as_str) {
                        lines.push(format!("  Next: {action}"));
                    }
                }
            }
        }
        lines.push("Use --json for UUIDs, metadata, and full drift details.".to_owned());
        return Some(lines.join("\n"));
    }

    if object.contains_key("project_id") && object.contains_key("base_id") {
        let identity = object.get("os_identity");
        return Some(
            [
                format!("Project: {}", string_at(object.get("project_id"), "-")),
                format!("Base: {}", string_at(object.get("base_id"), "-")),
                format!("State: {}", string_at(object.get("state"), "-")),
                format!("VM UUID: {}", string_at(object.get("vm_uuid"), "-")),
                format!(
                    "Snapshot UUID: {}",
                    string_at(object.get("snapshot_uuid"), "-")
                ),
                format!(
                    "OS: {} {} build {}",
                    identity
                        .and_then(|item| item.get("caption"))
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("-"),
                    identity
                        .and_then(|item| item.get("display_version"))
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("-"),
                    identity
                        .and_then(|item| item.get("build"))
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("-")
                ),
                "Use --json for the complete base record.".to_owned(),
            ]
            .join("\n"),
        );
    }

    if object.contains_key("project")
        && (object.contains_key("branch") || object.contains_key("current_branch"))
    {
        return Some(format!(
            "Project: {}\nCurrent branch: {}",
            string_at(object.get("project"), "-"),
            string_at(
                object
                    .get("branch")
                    .or_else(|| object.get("current_branch")),
                "-"
            )
        ));
    }
    None
}

fn memory_policy_summary(value: Option<&serde_json::Value>) -> String {
    let Some(policy) = value.and_then(serde_json::Value::as_object) else {
        return "unknown".to_owned();
    };
    let guest = policy
        .get("guest_memory_mb")
        .and_then(serde_json::Value::as_u64)
        .map_or_else(|| "?".to_owned(), |value| value.to_string());
    let reserve = policy
        .get("reserve_mb")
        .and_then(serde_json::Value::as_u64)
        .map_or_else(|| "?".to_owned(), |value| value.to_string());
    let source = string_at(policy.get("source"), "?");
    format!("{guest}+{reserve}MiB({source})")
}

fn operation_age_summary(value: Option<&Value>) -> String {
    let Some(timestamp) = value.and_then(Value::as_str) else {
        return "unknown".to_owned();
    };
    let Ok(timestamp) = chrono::DateTime::parse_from_rfc3339(timestamp) else {
        return "unknown".to_owned();
    };
    let seconds = Utc::now()
        .signed_duration_since(timestamp.with_timezone(&Utc))
        .num_seconds()
        .max(0);
    if seconds < 60 {
        format!("{seconds}s")
    } else if seconds < 3_600 {
        format!("{}m{}s", seconds / 60, seconds % 60)
    } else if seconds < 86_400 {
        format!("{}h{}m", seconds / 3_600, (seconds % 3_600) / 60)
    } else {
        format!("{}d{}h", seconds / 86_400, (seconds % 86_400) / 3_600)
    }
}

fn string_at<'a>(value: Option<&'a serde_json::Value>, fallback: &'a str) -> &'a str {
    value
        .and_then(serde_json::Value::as_str)
        .unwrap_or(fallback)
}

fn drift_count(value: Option<&serde_json::Value>) -> usize {
    value
        .and_then(serde_json::Value::as_array)
        .map_or(0, Vec::len)
}

fn live_state(value: Option<&serde_json::Value>) -> &'static str {
    let Some(value) = value else {
        return "unknown";
    };
    if value
        .get("running")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false)
    {
        "Running"
    } else if value
        .get("powered_off")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false)
    {
        "PoweredOff"
    } else if value
        .get("saved")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false)
    {
        "Saved"
    } else if value
        .get("aborted")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false)
    {
        "Aborted"
    } else {
        "other"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
                    ..
                }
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
                "op-123",
                "lab",
                Some("kb5073455"),
            ),
            serde_json::json!([
                "winbranch operation show op-123",
                "winbranch status --project lab --json",
                "winbranch branch resume kb5073455 --project lab",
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
    fn privilege_boundaries_separate_vbox_and_debugger_process_control() {
        let branch_start = Cli::try_parse_from(["winbranch", "branch", "start"]).unwrap();
        assert!(command_uses_virtualbox(&branch_start.command));
        assert_eq!(
            privilege_requirement(&branch_start.command),
            PrivilegeRequirement::NonElevatedVirtualBox
        );
        let operation_resume =
            Cli::try_parse_from(["winbranch", "operation", "resume", "op-123"]).unwrap();
        assert!(command_uses_virtualbox(&operation_resume.command));
        assert_eq!(
            privilege_requirement(&operation_resume.command),
            PrivilegeRequirement::NonElevatedVirtualBox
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
        ] {
            let parsed = Cli::try_parse_from(arguments).unwrap();
            assert!(!command_uses_virtualbox(&parsed.command));
            assert_eq!(
                privilege_requirement(&parsed.command),
                PrivilegeRequirement::Any
            );
        }

        for command in ["enable", "disable", "status"] {
            let parsed = Cli::try_parse_from(["winbranch", "debug", command]).unwrap();
            assert!(command_uses_virtualbox(&parsed.command));
            assert_eq!(
                privilege_requirement(&parsed.command),
                PrivilegeRequirement::NonElevatedVirtualBox
            );
        }

        let debugger_start = Cli::try_parse_from(["winbranch", "debug", "start"]).unwrap();
        assert!(!command_uses_virtualbox(&debugger_start.command));
        assert_eq!(
            privilege_requirement(&debugger_start.command),
            PrivilegeRequirement::ElevatedDebugger
        );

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
        assert!(!command_uses_virtualbox(&kb_select.command));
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
    fn privilege_enforcement_rejects_cross_integrity_vbox_control() {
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
        assert!(enforce_privilege_boundary(&debugger_start.command, &normal).is_err());
        assert!(enforce_privilege_boundary(&debugger_start.command, &elevated).is_ok());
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
        let mut relay = CtrlCCancelRelay::spawn(&database, operation.operation_id.clone()).unwrap();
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
}
