use anyhow::{Context, Result, bail};
use chrono::Utc;
use clap::{Parser, Subcommand, ValueEnum, error::ErrorKind};
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashSet},
    env,
    io::IsTerminal,
    path::{Path, PathBuf},
    process::Command as ProcessCommand,
    sync::{
        Mutex,
        atomic::{AtomicBool, AtomicU32, Ordering},
        mpsc::{self, RecvTimeoutError, Sender},
    },
    thread::JoinHandle,
};
use winbranch_domain::{content_hash, sha256_file};
use winbranch_hypervisor::BranchCloneMode;
use winbranch_orchestrator::{NativeOrchestrator, PayloadExecutionProfile};
use winbranch_state::{NewOperation, OperationRecord, OperationStatus, StateStore};
use windows_sys::Win32::{
    Foundation::{
        CloseHandle, ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER, FILETIME, GetLastError,
    },
    System::Console::{CTRL_BREAK_EVENT, CTRL_C_EVENT, SetConsoleCtrlHandler},
    System::Threading::{GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION},
};

static JSON_OUTPUT: AtomicBool = AtomicBool::new(false);
static VERBOSE_OUTPUT: AtomicBool = AtomicBool::new(false);
static JSONL_EVENTS: AtomicBool = AtomicBool::new(false);
static CTRL_C_COUNT: AtomicU32 = AtomicU32::new(0);
static TARGET_SELECTION: Mutex<Option<TargetSelection>> = Mutex::new(None);
static ERROR_OPERATION_ID: Mutex<Option<String>> = Mutex::new(None);
static READ_SEMANTICS: Mutex<&'static str> = Mutex::new("unknown");
static OUTPUT_LOCALE: Mutex<&'static str> = Mutex::new("en");

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
struct TargetSelection {
    project_id: Option<String>,
    project_source: &'static str,
    branch_id: Option<String>,
    branch_source: Option<&'static str>,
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
    /// Project to operate on. Interactive mode may use the workspace project
    /// cursor or a unique project; explicit mode never does.
    #[arg(long, global = true, value_name = "PROJECT_ID")]
    project: Option<String>,
    /// Automation contract: require --project and disable branch cursor fallback;
    /// branch-scoped commands must also pass --branch.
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
    /// concise human summary.
    #[arg(long, global = true)]
    json: bool,
    /// Show the concise human result followed by the complete structured payload.
    #[arg(long, global = true, conflicts_with = "json")]
    verbose: bool,
    /// Stream schema-versioned progress events to stderr; final output remains on stdout.
    #[arg(long, global = true, value_enum, value_name = "FORMAT")]
    events: Option<EventFormatArg>,
    /// Human-message locale. Machine codes and JSON field names always remain English.
    #[arg(long, global = true, value_enum, default_value_t = LocaleArg::En)]
    locale: LocaleArg,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum EventFormatArg {
    Jsonl,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum LocaleArg {
    En,
    Ko,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Diagnose workspace, state, VirtualBox, tool paths and active locks without fixing anything.
    Doctor,
    /// List and select the workspace project cursor used only by interactive convenience mode.
    Project {
        #[command(subcommand)]
        command: ProjectCommand,
    },
    /// Show the current Windows token and WinBranch privilege boundaries.
    Privilege {
        #[command(subcommand)]
        command: PrivilegeCommand,
    },
    /// Manage the global guest-administrator credential; reveal is always explicit.
    Credential {
        #[command(subcommand)]
        command: CredentialCommand,
    },
    /// Register, discover, and inspect host Windows installation media.
    Iso {
        #[command(subcommand)]
        command: IsoCommand,
    },
    /// Create, resume, inspect, or destroy sealed base VMs from a recipe.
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
    /// Create and operate branch VMs, or inspect their immutable instance history.
    Branch {
        #[command(subcommand)]
        command: BranchCommand,
    },
    /// Explore, verify, export, and safely prune immutable artifact evidence.
    Artifact {
        #[command(subcommand)]
        command: ArtifactCommand,
    },
    /// Manage the cold snapshot tree of a branch VM.
    Snapshot {
        #[command(subcommand)]
        command: SnapshotCommand,
    },
    /// Inspect or explicitly control the allowlisted guest agent transport.
    Agent {
        #[command(subcommand)]
        command: AgentCommand,
    },
    /// Select the current branch cursor for one project in interactive mode.
    Use {
        /// Existing branch display ID to store as the project cursor.
        branch_id: String,
    },
    /// Show the current interactive branch cursor for the selected project.
    Current,
    /// Summarize lifecycle, capability, operations and materialization without mutation.
    Status {
        /// Branch display ID; defaults to the interactive project cursor.
        #[arg(long)]
        branch: Option<String>,
    },
    /// Configure guest kernel debugging and print external KD/WinDbg connection guidance.
    Debug {
        #[command(subcommand)]
        command: DebugCommand,
    },
    /// Inventory or collect signed driver evidence from a VERIFIED branch.
    Driver {
        #[command(subcommand)]
        command: DriverCommand,
    },
    /// Transfer files through the bounded branch exchange root.
    File {
        #[command(subcommand)]
        command: FileCommand,
    },
    /// Stage and explicitly execute hash-bound host payloads inside one branch materialization.
    Payload {
        #[command(subcommand)]
        command: PayloadCommand,
    },
    /// Collect the allowlisted system artifact profile into immutable provenance storage.
    Collect {
        /// Branch display ID; defaults to the interactive project cursor.
        #[arg(long)]
        branch: Option<String>,
    },
    /// Compatibility alias for `branch destroy`.
    Destroy {
        /// Existing branch display ID; cursor fallback is intentionally disabled.
        branch_id: String,
        /// Hidden compatibility acknowledgement; canonical flows use a fresh plan hash.
        #[arg(long, conflicts_with_all = ["dry_run", "confirm_plan"])]
        confirm: bool,
        /// Print the complete destroy plan without creating an operation.
        #[arg(long, conflicts_with_all = ["confirm", "confirm_plan"])]
        dry_run: bool,
        /// Execute only if the complete fresh destroy plan still matches this hash.
        #[arg(long, value_name = "HASH", conflicts_with_all = ["confirm", "dry_run"])]
        confirm_plan: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum ProjectCommand {
    /// List every known project, its branch cursor, and whether it is the workspace current project.
    List,
    /// Show the workspace current project and its branch cursor without mutation.
    Current,
    /// Select an existing project for subsequent non-explicit interactive commands.
    Use {
        /// Existing project identifier to store as the workspace cursor.
        project_id: String,
    },
}

#[derive(Debug, Subcommand)]
enum PrivilegeCommand {
    /// Inspect the current Windows identity, integrity level, and allowed process boundaries.
    Status,
}

#[derive(Debug, Subcommand)]
enum CredentialCommand {
    /// Store or replace the global guest-administrator credential after an interactive prompt.
    Set {
        /// Global credential identifier referenced by base recipes.
        credential_id: String,
        /// Optional guest username stored with the secret.
        #[arg(long)]
        username: Option<String>,
    },
    /// Show presence, username, global scope and storage policy without revealing the password.
    Status {
        /// Global credential identifier whose metadata is inspected.
        credential_id: String,
    },
    /// Intentionally reveal the password; redirected output requires an additional acknowledgement.
    Reveal {
        /// Global credential identifier whose secret is intentionally revealed.
        credential_id: String,
        /// Permit secret output when stdout is not an interactive terminal.
        #[arg(long)]
        allow_redirect: bool,
    },
    /// Compatibility alias for `credential reveal`; scheduled for removal after the documented transition.
    #[command(hide = true)]
    Show {
        credential_id: String,
        #[arg(long)]
        allow_redirect: bool,
    },
}

#[derive(Debug, Subcommand)]
enum IsoCommand {
    /// Inspect and register one ISO path; does not start a VM.
    Register {
        /// Absolute path or workspace-relative ISO path.
        path: PathBuf,
    },
    /// Scan the configured host scope and persist successfully inspected ISOs.
    Scan,
    /// List stored ISO records without rescanning the host.
    List,
    /// Show one stored ISO record without rescanning the host.
    Inspect {
        /// ISO identifier returned by register or scan.
        iso_id: String,
    },
}

#[derive(Debug, Subcommand)]
enum BaseCommand {
    /// Create and seal a base VM; interrupted work must use `base resume`.
    Create {
        /// Base recipe YAML path.
        #[arg(long)]
        spec: PathBuf,
    },
    /// Resume a persisted incomplete base operation without creating a duplicate VM.
    Resume {
        /// Existing base identifier.
        base_id: String,
        /// Optional compatible recipe path; otherwise the persisted recipe is used.
        #[arg(long)]
        spec: Option<PathBuf>,
    },
    /// Show the stored base record; this is a pure state-DB read.
    Status {
        /// Existing base identifier.
        base_id: String,
    },
    /// Destroy a project-owned base only after explicit acknowledgement.
    Destroy {
        /// Existing base identifier.
        base_id: String,
        /// Compatibility acknowledgement; prefer --dry-run then --confirm-plan HASH.
        #[arg(long, conflicts_with_all = ["dry_run", "confirm_plan"])]
        confirm: bool,
        /// Print VM state, dependencies, reclaimed bytes and a fingerprint-bound plan.
        #[arg(long, conflicts_with_all = ["confirm", "confirm_plan"])]
        dry_run: bool,
        /// Execute only if the complete fresh plan still matches this hash.
        #[arg(long, value_name = "HASH", conflicts_with_all = ["confirm", "dry_run"])]
        confirm_plan: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum OperationCommand {
    /// List persisted operations for the selected project.
    List {
        /// Optional branch filter; omission lists every operation in the project.
        #[arg(long)]
        branch: Option<String>,
    },
    /// Show one operation and every resource lock it currently owns.
    Show {
        /// Persisted `op-...` identifier.
        operation_id: String,
    },
    /// Wait until an operation reaches a terminal state or the timeout expires.
    Watch {
        /// Persisted `op-...` identifier to poll until terminal or timeout.
        operation_id: String,
        /// State-DB polling interval in milliseconds.
        #[arg(long, default_value_t = 1000, value_parser = clap::value_parser!(u64).range(100..))]
        interval_ms: u64,
        /// Optional maximum wait duration; omission waits until terminal.
        #[arg(long)]
        timeout_seconds: Option<u64>,
    },
    /// Request cancellation. The owner stops only at a persisted safe checkpoint.
    Cancel {
        /// Running operation that should receive a cooperative cancel request.
        operation_id: String,
    },
    /// Recover a stale lock only after owner identity and heartbeat verification.
    Recover {
        /// Running operation whose owner process and heartbeat are verified stale.
        operation_id: String,
        /// Minimum heartbeat age before process-identity recovery is considered.
        #[arg(long, default_value_t = 30, value_parser = clap::value_parser!(u64).range(15..))]
        stale_after_seconds: u64,
    },
    /// Resume base/branch creation or recover a snapshot operation from journal and live evidence.
    Resume {
        /// Failed or interrupted source operation whose durable evidence is reused.
        operation_id: String,
    },
}

#[derive(Debug, Subcommand)]
enum KbCommand {
    /// Show the stored candidate set, compatibility diagnostics, and decision fingerprint.
    Candidates {
        /// Branch display ID; defaults to the interactive project cursor.
        #[arg(long)]
        branch: Option<String>,
    },
    /// Show the same persisted KB decision state as `kb candidates`.
    Status {
        /// Branch display ID; defaults to the interactive project cursor.
        #[arg(long)]
        branch: Option<String>,
    },
    /// Approve one persisted GUID for this fingerprint; `branch resume` may install it.
    Select {
        /// Branch display ID; defaults to the interactive project cursor.
        #[arg(long)]
        branch: Option<String>,
        /// Exact GUID from the persisted candidate set; this is an explicit operator override.
        #[arg(long)]
        guid: String,
    },
    /// Reject one GUID for this fingerprint; `branch resume` re-evaluates the remainder.
    Reject {
        /// Branch display ID; defaults to the interactive project cursor.
        #[arg(long)]
        branch: Option<String>,
        /// Exact GUID from the persisted candidate set.
        #[arg(long)]
        guid: String,
        /// Durable operator explanation for rejecting this candidate fingerprint.
        #[arg(long)]
        reason: String,
    },
}

#[derive(Debug, Subcommand)]
enum BranchCommand {
    /// Create a new branch. Existing incomplete branches must use `branch resume`.
    Create {
        /// Sealed base identifier used as the clone source.
        #[arg(long)]
        base: String,
        /// Optional KB number; omit for the control branch.
        #[arg(long)]
        kb: Option<String>,
        /// Optional branch display ID; otherwise a deterministic name is derived.
        #[arg(long)]
        name: Option<String>,
    },
    /// Clone an immutable point from an existing branch into a new branch.
    Clone {
        /// Existing source branch display ID; never inferred from the target name.
        #[arg(long)]
        source_branch: String,
        /// Managed immutable snapshot name, UUID, or unique UUID prefix.
        #[arg(long, conflicts_with = "source_working")]
        source_snapshot: Option<String>,
        /// Capture the current working state as a protected checkpoint before cloning.
        #[arg(long, conflicts_with = "source_snapshot", requires = "checkpoint")]
        source_working: bool,
        /// Visible checkpoint name required by --source-working.
        #[arg(long, requires = "source_working")]
        checkpoint: Option<String>,
        /// New target branch display ID.
        #[arg(long)]
        name: String,
        /// Linked preserves a source dependency; full requires independent disk capacity.
        #[arg(long, value_enum, default_value_t = BranchCloneModeArg::Linked)]
        mode: BranchCloneModeArg,
        /// Stop a running source before the cold-only clone preflight.
        #[arg(long)]
        stop: bool,
        /// Keep the current project cursor instead of selecting the new PENDING target.
        #[arg(long)]
        no_use: bool,
    },
    /// Resume persisted work; a KB decision can trigger download, install, reboot, and verify.
    Resume {
        /// Existing incomplete or NEEDS_USER_ACTION branch display ID.
        branch_id: String,
    },
    /// Safely abandon an incomplete branch while explicitly choosing resource retention.
    Abandon {
        /// Existing branch display ID to abandon.
        branch_id: String,
        /// Keep preserves current power; archive additionally requires cold PoweredOff; delete uses destroy policy.
        #[arg(long, value_enum)]
        policy: BranchAbandonPolicyArg,
        /// Operator reason stored in immutable operation evidence.
        #[arg(long)]
        reason: String,
        /// Print a side-effect-free, fingerprint-bound policy plan.
        #[arg(long, conflicts_with = "confirm_plan")]
        dry_run: bool,
        /// Execute only when the fresh policy plan still matches this hash.
        #[arg(long, value_name = "HASH", conflicts_with = "dry_run")]
        confirm_plan: Option<String>,
    },
    /// Request a normal shutdown, or an explicitly forced stop, without changing lifecycle intent.
    Stop {
        /// Branch display ID; defaults to the interactive project cursor.
        #[arg(long)]
        branch: Option<String>,
        /// Permit the documented forced-stop fallback when normal shutdown cannot complete.
        #[arg(long)]
        force: bool,
        /// Print the current VM state and force-stop consequences without stopping it.
        #[arg(long, requires = "force", conflicts_with = "confirm_plan")]
        dry_run: bool,
        /// Force-stop only if the fresh VM-state-bound plan still matches this hash.
        #[arg(
            long,
            value_name = "HASH",
            requires = "force",
            conflicts_with = "dry_run"
        )]
        confirm_plan: Option<String>,
    },
    /// Start a VERIFIED branch subject to the resolved host-memory reserve.
    Start {
        /// Branch display ID; defaults to the interactive project cursor.
        #[arg(long)]
        branch: Option<String>,
    },
    /// Show the branch guest Windows release/build/edition/architecture.
    /// Running VMs are queried live; stopped VMs use clearly marked stored data.
    Identity {
        /// Branch display ID; defaults to the interactive project cursor.
        #[arg(long)]
        branch: Option<String>,
    },
    /// Capture the branch display as an immutable artifact or an explicit host file.
    Screenshot {
        /// Branch display ID; defaults to the interactive project cursor.
        #[arg(long)]
        branch: Option<String>,
        /// Host destination; defaults to the immutable artifact namespace.
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Run an allowlisted PowerShell profile through the verified guest path.
    Powershell {
        /// Host PowerShell script path.
        #[arg(long)]
        script: PathBuf,
        /// Branch display ID; defaults to the interactive project cursor.
        #[arg(long)]
        branch: Option<String>,
        /// Guest execution timeout; failure preserves operation evidence.
        #[arg(long, default_value_t = 900)]
        timeout_seconds: u64,
    },
    /// Delete one project-owned branch VM and its differencing media.
    Destroy {
        /// Existing branch display ID; cursor fallback is intentionally disabled.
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
    /// Show every immutable instance that has used a branch display ID.
    History {
        /// Branch display ID whose active and destroyed instances are listed.
        branch_id: String,
    },
}

#[derive(Debug, Subcommand)]
enum ArtifactCommand {
    /// List indexed artifacts across every active or destroyed instance of a branch ID.
    List {
        /// Branch display ID; cursor fallback is disabled by --explicit.
        #[arg(long)]
        branch: Option<String>,
    },
    /// Re-hash one indexed artifact at its immutable provenance path.
    Verify {
        /// Immutable artifact identifier returned by `artifact list`.
        artifact_id: String,
    },
    /// Export one verified artifact plus a schema-versioned manifest to a new directory.
    Export {
        /// Immutable artifact identifier returned by `artifact list`.
        artifact_id: String,
        /// Absolute parent directory; an artifact-ID child directory must not already exist.
        #[arg(long)]
        destination: PathBuf,
    },
    /// Remove only unindexed `.partial` files older than one hour; indexed evidence is preserved.
    Prune {
        /// Branch display ID; cursor fallback is disabled by --explicit.
        #[arg(long)]
        branch: Option<String>,
        /// Produce a side-effect-free candidate list and fingerprint-bound plan hash.
        #[arg(long, conflicts_with = "confirm_plan")]
        dry_run: bool,
        /// Execute only if the complete candidate set still matches this plan hash.
        #[arg(long, value_name = "HASH", conflicts_with = "dry_run")]
        confirm_plan: Option<String>,
    },
}

#[derive(Debug, Clone, Copy, Serialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
enum BranchCloneModeArg {
    Linked,
    Full,
}

#[derive(Debug, Clone, Copy, Serialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
enum BranchAbandonPolicyArg {
    Keep,
    Archive,
    Delete,
}

impl BranchAbandonPolicyArg {
    fn as_str(self) -> &'static str {
        match self {
            Self::Keep => "keep",
            Self::Archive => "archive",
            Self::Delete => "delete",
        }
    }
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
    /// Run one explicit hash-bound payload in a clean disposable snapshot clone.
    PayloadTest {
        /// Exact snapshot name, UUID, or unique UUID prefix used as the disposable test source.
        reference: String,
        /// Host regular file or directory staged only into the disposable branch.
        #[arg(long)]
        source: PathBuf,
        /// Display name and, for a single file, its exact staged filename.
        #[arg(long)]
        name: String,
        /// Executable path relative to a staged directory; required for directories.
        #[arg(long, value_name = "RELATIVE_PATH")]
        entry: Option<String>,
        /// One literal argv element; repeat to preserve exact argument boundaries.
        #[arg(long = "arg", allow_hyphen_values = true)]
        argv: Vec<String>,
        /// Process timeout in the disposable guest.
        #[arg(long, default_value_t = 900, value_parser = clap::value_parser!(u64).range(1..=86400))]
        timeout_seconds: u64,
        /// Explicit execution authority; restricted is unavailable until a restricted runner exists.
        #[arg(long, value_enum)]
        execution_profile: PayloadExecutionProfileArg,
        /// Existing or creatable absolute host directory for manifest and raw output evidence.
        #[arg(long)]
        results: PathBuf,
        /// Source branch; explicit mode requires this argument.
        #[arg(long)]
        branch: Option<String>,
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
    /// Release one exact BACKUP_REQUIRED binding without deleting the backup or snapshot.
    Unbind {
        /// Backup identifier named by the BACKUP_REQUIRED protection.
        backup_id: String,
        /// Print the fingerprint-bound binding-removal plan without changing SQLite state.
        #[arg(long, conflicts_with = "confirm_plan")]
        dry_run: bool,
        /// Fresh plan hash authorizing removal of only BACKUP_REQUIRED:<BACKUP_ID>.
        #[arg(long, value_name = "HASH", conflicts_with = "dry_run")]
        confirm_plan: Option<String>,
    },
    /// Permanently remove one unbound backup VM and its owned payload directory.
    Delete {
        /// Backup identifier returned by snapshot backup create.
        backup_id: String,
        /// Print the identity-, ownership-, state-, and path-bound deletion plan.
        #[arg(long, conflicts_with = "confirm_plan")]
        dry_run: bool,
        /// Fresh plan hash authorizing deletion of exactly this owned backup.
        #[arg(long, value_name = "HASH", conflicts_with = "dry_run")]
        confirm_plan: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum DebugCommand {
    /// Inspect stored gates and print the exact guest/external-debugger handoff without mutation.
    Prepare {
        /// Branch display ID; defaults to the interactive project cursor.
        #[arg(long)]
        branch: Option<String>,
    },
    /// Configure or inspect guest BCD and VirtualBox UART from a normal PowerShell.
    Guest {
        #[command(subcommand)]
        command: DebugGuestCommand,
    },
    /// Reject legacy host-process control commands and point to `debug connection`.
    #[command(hide = true)]
    Host {
        #[command(subcommand)]
        command: DebugHostCommand,
    },
    /// Enable guest kernel debugging and VirtualBox UART1 named-pipe transport.
    #[command(hide = true)]
    Enable {
        #[arg(long)]
        branch: Option<String>,
    },
    /// Disable guest kernel debugging and VirtualBox UART1.
    #[command(hide = true)]
    Disable {
        #[arg(long)]
        branch: Option<String>,
    },
    /// Show guest BCD, UART, VM, and stored branch debug configuration separately.
    Status {
        /// Branch display ID; defaults to the interactive project cursor.
        #[arg(long)]
        branch: Option<String>,
    },
    /// Print copyable classic KD/WinDbg serial-pipe commands without launching either tool.
    Connection {
        /// Branch display ID; defaults to the interactive project cursor.
        #[arg(long)]
        branch: Option<String>,
        /// Intentionally include the guest administrator password in the result.
        #[arg(long)]
        show_credential: bool,
        /// Permit credential output when stdout is not an interactive terminal.
        #[arg(long, requires = "show_credential")]
        allow_redirect: bool,
    },
    /// Legacy compatibility command; WinBranch no longer starts host debuggers.
    #[command(hide = true)]
    Start {
        #[arg(long)]
        branch: Option<String>,
    },
    /// Legacy compatibility command; WinBranch no longer stops host debuggers.
    #[command(hide = true)]
    Stop {
        #[arg(long)]
        branch: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum DebugGuestCommand {
    /// Enable guest BCD debugging, cold UART1 and verify the rebooted guest state.
    Enable {
        /// Branch display ID; defaults to the interactive project cursor.
        #[arg(long)]
        branch: Option<String>,
    },
    /// Disable guest BCD debugging and cold UART1 after a verified guest shutdown.
    Disable {
        /// Branch display ID; defaults to the interactive project cursor.
        #[arg(long)]
        branch: Option<String>,
    },
    /// Live-probe guest BCD/UART/VM state without persisting lifecycle changes.
    Status {
        /// Branch display ID; defaults to the interactive project cursor.
        #[arg(long)]
        branch: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum DebugHostCommand {
    /// Legacy compatibility command; returns external-responsibility guidance.
    Start {
        /// Branch whose external debugger connection guidance is requested.
        #[arg(long)]
        branch: Option<String>,
    },
    /// Legacy compatibility command; returns external-responsibility guidance.
    Stop {
        /// Branch whose external debugger connection guidance is requested.
        #[arg(long)]
        branch: Option<String>,
    },
    /// Legacy compatibility command; use `debug connection` for the handoff.
    Status {
        /// Branch whose stored guest/host handoff is inspected.
        #[arg(long)]
        branch: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum AgentCommand {
    /// Explicitly manage the opt-in localhost-forwarded agent TCP transport.
    Tcp {
        #[command(subcommand)]
        command: AgentTcpCommand,
    },
    /// Read allowlisted agent service diagnostics through Guest Control.
    Diagnostics {
        /// Branch display ID; defaults to the interactive project cursor.
        #[arg(long)]
        branch: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum AgentTcpCommand {
    /// Enable the persisted TCP transport after VERIFIED materialization checks.
    Enable {
        /// Branch display ID; defaults to the interactive project cursor.
        #[arg(long)]
        branch: Option<String>,
        /// Loopback host port forwarded through the existing branch NAT NIC.
        #[arg(long, default_value_t = 24_921)]
        host_port: u16,
        /// Guest LocalSystem agent listener port.
        #[arg(long, default_value_t = 49_821)]
        guest_port: u16,
    },
    /// Show persisted and live transport state without changing it.
    Status {
        /// Branch display ID; defaults to the interactive project cursor.
        #[arg(long)]
        branch: Option<String>,
    },
    /// Disable only the WinBranch-owned forwarding rule and agent listener.
    Disable {
        /// Branch display ID; defaults to the interactive project cursor.
        #[arg(long)]
        branch: Option<String>,
    },
    /// List active allowlisted requests without mutation.
    Active {
        /// Branch display ID; defaults to the interactive project cursor.
        #[arg(long)]
        branch: Option<String>,
    },
    /// Request cancellation of one active agent request at a safe checkpoint.
    Cancel {
        /// Allowlisted agent request identifier returned by an earlier operation.
        request_id: String,
        /// Branch display ID; defaults to the interactive project cursor.
        #[arg(long)]
        branch: Option<String>,
    },
    /// Show the persisted request journal and terminal evidence.
    Journal {
        /// Allowlisted agent request identifier whose journal is inspected.
        request_id: String,
        /// Branch display ID; defaults to the interactive project cursor.
        #[arg(long)]
        branch: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum DriverCommand {
    /// Inventory installed drivers and record immutable provenance.
    Inventory {
        /// Branch display ID; defaults to the interactive project cursor.
        #[arg(long)]
        branch: Option<String>,
    },
    /// Collect one active driver binary and package into immutable provenance storage.
    Collect {
        /// Exact Windows service name whose correlated driver package is collected.
        #[arg(long)]
        service: String,
        /// Branch display ID; defaults to the interactive project cursor.
        #[arg(long)]
        branch: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum FileCommand {
    /// Show the bounded guest exchange root and prohibited path classes.
    Root {
        /// Branch display ID; defaults to the interactive project cursor.
        #[arg(long)]
        branch: Option<String>,
    },
    /// Copy a host file or directory into the bounded guest exchange root.
    Put {
        /// Existing host regular file or directory; relative paths use the workspace.
        source: PathBuf,
        /// Relative path below this branch's fixed guest exchange root.
        destination: String,
        /// Branch display ID; defaults to the interactive project cursor.
        #[arg(long)]
        branch: Option<String>,
        /// Create missing directories only below the bounded guest exchange root.
        #[arg(long)]
        create_dirs: bool,
        /// Permit replacing regular files only through the plan/hash contract.
        #[arg(long)]
        overwrite: bool,
        /// Probe host and guest content without writing, then print a hash-bound overwrite plan.
        #[arg(long, requires = "overwrite", conflicts_with = "confirm_plan")]
        dry_run: bool,
        /// Overwrite only if fresh host and guest content evidence matches this hash.
        #[arg(
            long,
            value_name = "HASH",
            requires = "overwrite",
            conflicts_with = "dry_run"
        )]
        confirm_plan: Option<String>,
    },
    /// Copy a guest exchange file or directory to a host destination with hash verification.
    Get {
        /// Existing relative file or directory below the fixed guest exchange root.
        source: String,
        /// Host file or directory destination; relative paths use the workspace.
        destination: PathBuf,
        /// Branch display ID; defaults to the interactive project cursor.
        #[arg(long)]
        branch: Option<String>,
        /// Create missing host parent directories within the selected destination.
        #[arg(long)]
        create_dirs: bool,
        /// Permit replacing regular host files only through the plan/hash contract.
        #[arg(long)]
        overwrite: bool,
        /// Probe guest source and host destination without writing, then print a hash-bound plan.
        #[arg(long, requires = "overwrite", conflicts_with = "confirm_plan")]
        dry_run: bool,
        /// Overwrite only if fresh guest and host content evidence matches this hash.
        #[arg(
            long,
            value_name = "HASH",
            requires = "overwrite",
            conflicts_with = "dry_run"
        )]
        confirm_plan: Option<String>,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum PayloadExecutionProfileArg {
    /// Reserved safe profile; currently reports a blocker because no low-privilege runner exists.
    Restricted,
    /// Execute the exact staged entry as the configured recipe guest account without content filtering.
    UnrestrictedUser,
    /// Execute the exact staged entry as LocalSystem through WinBranch Agent without content filtering.
    UnrestrictedSystem,
}

impl From<PayloadExecutionProfileArg> for PayloadExecutionProfile {
    fn from(value: PayloadExecutionProfileArg) -> Self {
        match value {
            PayloadExecutionProfileArg::Restricted => Self::Restricted,
            PayloadExecutionProfileArg::UnrestrictedUser => Self::UnrestrictedUser,
            PayloadExecutionProfileArg::UnrestrictedSystem => Self::UnrestrictedSystem,
        }
    }
}

#[derive(Debug, Subcommand)]
enum PayloadCommand {
    /// Stage and bind host content; requires exact --explicit project and branch targets.
    Stage {
        /// Existing host regular file or directory; relative paths use the workspace.
        source: PathBuf,
        /// Display name and, for a single file, its exact staged filename.
        #[arg(long)]
        name: String,
        /// Executable path relative to a staged directory; required for directories.
        #[arg(long, value_name = "RELATIVE_PATH")]
        entry: Option<String>,
        /// Existing branch display ID; explicit mode requires this argument.
        #[arg(long)]
        branch: Option<String>,
    },
    /// List payload records bound to the active branch instance without contacting the VM.
    List {
        /// Existing branch display ID; explicit mode requires this argument.
        #[arg(long)]
        branch: Option<String>,
    },
    /// Show one payload record without contacting the VM.
    Show {
        /// Durable payload identifier returned by `payload stage`.
        payload_id: String,
        /// Existing branch display ID; explicit mode requires this argument.
        #[arg(long)]
        branch: Option<String>,
    },
    /// List durable executions of one payload without contacting the VM.
    Runs {
        /// Durable payload identifier returned by `payload stage`.
        payload_id: String,
        /// Existing branch display ID; explicit mode requires this argument.
        #[arg(long)]
        branch: Option<String>,
    },
    /// Show one durable payload execution, its source operation, plan, result, and receipt.
    RunShow {
        /// Durable `payload-run-...` identifier.
        run_id: String,
        /// Existing branch display ID; explicit mode requires this argument.
        #[arg(long)]
        branch: Option<String>,
    },
    /// Plan or run the exact entry; requires exact --explicit project and branch targets.
    Run {
        /// Durable payload identifier returned by `payload stage`.
        payload_id: String,
        /// One literal argv element; repeat to preserve exact argument boundaries.
        #[arg(long = "arg", allow_hyphen_values = true)]
        argv: Vec<String>,
        /// Execution timeout; system profile kills the tree, user profile requests process termination.
        #[arg(long, default_value_t = 900, value_parser = clap::value_parser!(u64).range(1..=86400))]
        timeout_seconds: u64,
        /// Required execution authority; unrestricted profiles deliberately disable content filtering.
        #[arg(long, value_enum)]
        execution_profile: PayloadExecutionProfileArg,
        /// Print the complete hash-bound run plan without executing or persisting a run.
        #[arg(long, conflicts_with = "confirm_plan")]
        dry_run: bool,
        /// Execute only if the complete fresh run plan still matches this hash.
        #[arg(long, value_name = "HASH", conflicts_with = "dry_run")]
        confirm_plan: Option<String>,
        /// Existing branch display ID; explicit mode requires this argument.
        #[arg(long)]
        branch: Option<String>,
    },
    /// Safely terminalize an orphaned RUNNING payload execution without executing it again.
    RunRecover {
        /// Durable `payload-run-...` identifier left in RUNNING state.
        run_id: String,
        /// Print live liveness/result evidence and a hash-bound recovery plan.
        #[arg(long, conflicts_with = "confirm_plan")]
        dry_run: bool,
        /// Recover only if the complete fresh liveness/result plan still matches this hash.
        #[arg(long, value_name = "HASH", conflicts_with = "dry_run")]
        confirm_plan: Option<String>,
        /// Existing branch display ID; explicit mode requires this argument.
        #[arg(long)]
        branch: Option<String>,
    },
    /// Delete exact staged guest content while retaining payload/run audit records.
    Delete {
        /// Durable payload identifier returned by `payload stage`.
        payload_id: String,
        /// Print live manifest, active-run blockers, consequences, and a hash-bound plan.
        #[arg(long, conflicts_with = "confirm_plan")]
        dry_run: bool,
        /// Delete only if the complete fresh plan still matches this hash.
        #[arg(long, value_name = "HASH", conflicts_with = "dry_run")]
        confirm_plan: Option<String>,
        /// Existing branch display ID; explicit mode requires this argument.
        #[arg(long)]
        branch: Option<String>,
    },
}

fn main() {
    JSON_OUTPUT.store(
        env::args_os().any(|argument| argument == "--json"),
        Ordering::Relaxed,
    );
    let raw_arguments = env::args_os().collect::<Vec<_>>();
    if raw_arguments
        .windows(2)
        .any(|pair| pair[0] == "--locale" && pair[1].to_string_lossy().eq_ignore_ascii_case("ko"))
    {
        *OUTPUT_LOCALE.lock().expect("output locale lock") = "ko";
    }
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
        let envelope = cli_error_envelope(&format!("{error:#}"));
        if JSON_OUTPUT.load(Ordering::Relaxed) {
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

fn run() -> Result<()> {
    *TARGET_SELECTION.lock().expect("target selection lock") = None;
    *ERROR_OPERATION_ID.lock().expect("error operation lock") = None;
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
    JSON_OUTPUT.store(cli.json, Ordering::Relaxed);
    VERBOSE_OUTPUT.store(cli.verbose, Ordering::Relaxed);
    JSONL_EVENTS.store(cli.events.is_some(), Ordering::Relaxed);
    *OUTPUT_LOCALE.lock().expect("output locale lock") = match cli.locale {
        LocaleArg::En => "en",
        LocaleArg::Ko => "ko",
    };
    *READ_SEMANTICS.lock().expect("read semantics lock") = command_read_semantics(&cli.command);
    configure_syntactic_target_selection(&cli);
    enforce_explicit_project_argument(&cli)?;
    enforce_explicit_branch_argument(&cli)?;
    enforce_payload_explicit_intent(&cli)?;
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
    configure_target_selection(&cli, &store, selected_project.as_deref())?;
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
        PrivilegeRequirement::Any => {}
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
        *ERROR_OPERATION_ID.lock().expect("error operation lock") =
            Some(session.record().operation_id.clone());
        if let Some(branch_id) = session.record().branch_id.as_ref() {
            let mut target = TARGET_SELECTION.lock().expect("target selection lock");
            if let Some(target) = target.as_mut()
                && target.branch_id.is_none()
            {
                target.branch_id = Some(branch_id.clone());
                target.branch_source = Some("resolved-resource");
            }
        }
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
    let progress_mode = if JSONL_EVENTS.load(Ordering::Relaxed) {
        Some(ProgressOutputMode::Jsonl)
    } else if !cli.json && std::io::stderr().is_terminal() {
        Some(ProgressOutputMode::Human)
    } else {
        None
    };
    let mut progress_relay = operation_session
        .as_ref()
        .zip(progress_mode)
        .map(|(session, mode)| {
            OperationProgressRelay::spawn(&state_path, session.record().operation_id.clone(), mode)
        })
        .transpose()?;

    let result = (|| -> Result<()> {
        match cli.command {
            Command::Privilege { .. } => unreachable!("privilege status returns before DB setup"),
            Command::Doctor => print(&doctor_report(
                &orchestrator,
                &workspace,
                &state_path,
                &host_context,
            )),
            Command::Project { command } => match command {
                ProjectCommand::List => print(&project_list_report(orchestrator.store())?),
                ProjectCommand::Current => print(&project_current_report(orchestrator.store())?),
                ProjectCommand::Use { project_id } => {
                    orchestrator.store().set_current_project(&project_id)?;
                    *TARGET_SELECTION.lock().expect("target selection lock") =
                        Some(TargetSelection {
                            project_id: Some(project_id.clone()),
                            project_source: "argument",
                            branch_id: orchestrator.store().cursor(&project_id)?,
                            branch_source: Some("project-cursor"),
                        });
                    print(&project_current_report(orchestrator.store())?)
                }
            },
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
                CredentialCommand::Status { credential_id } => {
                    print(&orchestrator.credential_status(&credential_id)?)
                }
                CredentialCommand::Reveal {
                    credential_id,
                    allow_redirect,
                }
                | CredentialCommand::Show {
                    credential_id,
                    allow_redirect,
                } => {
                    ensure_secret_output_allowed(allow_redirect)?;
                    print(&orchestrator.show_credential(&credential_id)?)
                }
            },
            Command::Iso { command } => match command {
                IsoCommand::Register { path } => print(&orchestrator.register_iso(&path)?),
                IsoCommand::Scan => print(&orchestrator.scan_isos()?),
                IsoCommand::List => print(&json!({
                    "schema_version":1,
                    "kind":"iso_catalog",
                    "resources":orchestrator.iso_resources()?,
                })),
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
                BaseCommand::Destroy {
                    base_id,
                    confirm,
                    dry_run,
                    confirm_plan,
                } => {
                    if dry_run {
                        print(&orchestrator.base_destroy_plan(project, &base_id)?)
                    } else if let Some(plan_hash) = confirm_plan.as_deref() {
                        print(&orchestrator.destroy_base_with_plan(project, &base_id, plan_hash)?)
                    } else {
                        print(&orchestrator.destroy_base(project, &base_id, confirm)?)
                    }
                }
            },
            Command::Operation { command } => match command {
                OperationCommand::List { branch } => print(&json!({
                    "project": project,
                    "branch": branch,
                    "operations": operations_with_stage(orchestrator.store().operations(project, branch.as_deref())?),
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
                    "stage": operation_stage_value(&operation.checkpoint, &operation.status.to_string()),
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
                        no_use,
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
                    !no_use,
                )?)
            }
            Command::Branch {
                command: BranchCommand::Resume { branch_id },
            } => print(&orchestrator.resume_branch(project, &branch_id)?),
            Command::Branch {
                command:
                    BranchCommand::Abandon {
                        branch_id,
                        policy,
                        reason,
                        dry_run,
                        confirm_plan,
                    },
            } => {
                if matches!(policy, BranchAbandonPolicyArg::Delete) {
                    if dry_run {
                        print(&orchestrator.branch_destroy_plan(project, &branch_id)?)
                    } else {
                        let plan_hash = confirm_plan.as_deref().ok_or_else(|| {
                            anyhow::anyhow!(
                                "USAGE_ERROR: branch abandon --policy delete requires --dry-run or --confirm-plan HASH"
                            )
                        })?;
                        print(
                            &orchestrator
                                .destroy_branch_with_plan(project, &branch_id, plan_hash)?,
                        )
                    }
                } else if dry_run {
                    print(&orchestrator.branch_abandon_plan(
                        project,
                        &branch_id,
                        policy.as_str(),
                        &reason,
                    )?)
                } else {
                    let plan_hash = confirm_plan.as_deref().ok_or_else(|| {
                        anyhow::anyhow!(
                            "USAGE_ERROR: branch abandon requires --dry-run or --confirm-plan HASH"
                        )
                    })?;
                    print(&orchestrator.branch_abandon(
                        project,
                        &branch_id,
                        policy.as_str(),
                        &reason,
                        plan_hash,
                    )?)
                }
            }
            Command::Branch {
                command:
                    BranchCommand::Stop {
                        branch,
                        force,
                        dry_run,
                        confirm_plan,
                    },
            } => {
                if force && dry_run {
                    print(&orchestrator.branch_force_stop_plan(project, branch.as_deref())?)
                } else if force {
                    let plan_hash = confirm_plan.as_deref().ok_or_else(|| {
                        anyhow::anyhow!(
                            "USAGE_ERROR: branch stop --force requires --dry-run or --confirm-plan HASH"
                        )
                    })?;
                    print(&orchestrator.stop_branch_with_plan(
                        project,
                        branch.as_deref(),
                        plan_hash,
                    )?)
                } else {
                    print(&orchestrator.stop_branch(project, branch.as_deref(), false)?)
                }
            }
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
            Command::Branch {
                command: BranchCommand::History { branch_id },
            } => print(&orchestrator.branch_history(project, &branch_id)?),
            Command::Artifact { command } => match command {
                ArtifactCommand::List { branch } => {
                    print(&orchestrator.artifact_list(project, branch.as_deref())?)
                }
                ArtifactCommand::Verify { artifact_id } => {
                    print(&orchestrator.artifact_verify(project, &artifact_id)?)
                }
                ArtifactCommand::Export {
                    artifact_id,
                    destination,
                } => print(&orchestrator.artifact_export(project, &artifact_id, &destination)?),
                ArtifactCommand::Prune {
                    branch,
                    dry_run,
                    confirm_plan,
                } => {
                    if dry_run {
                        print(&orchestrator.artifact_prune_plan(project, branch.as_deref())?)
                    } else {
                        let confirm_plan = confirm_plan.as_deref().ok_or_else(|| {
                            anyhow::anyhow!(
                                "USAGE_ERROR: artifact prune requires --dry-run or --confirm-plan HASH"
                            )
                        })?;
                        print(&orchestrator.artifact_prune(
                            project,
                            branch.as_deref(),
                            confirm_plan,
                        )?)
                    }
                }
            },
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
                SnapshotCommand::PayloadTest {
                    reference,
                    source,
                    name,
                    entry,
                    argv,
                    timeout_seconds,
                    execution_profile,
                    results,
                    branch,
                } => print(&orchestrator.snapshot_payload_test(
                    project,
                    branch.as_deref(),
                    &reference,
                    &source,
                    &name,
                    entry.as_deref(),
                    &argv,
                    timeout_seconds,
                    execution_profile.into(),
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
                    SnapshotBackupCommand::Unbind {
                        backup_id,
                        dry_run,
                        confirm_plan,
                    } => {
                        if dry_run {
                            print(&orchestrator.snapshot_backup_unbind_plan(project, &backup_id)?)
                        } else if let Some(confirm_plan) = confirm_plan {
                            print(&orchestrator.snapshot_backup_unbind(
                                project,
                                &backup_id,
                                &confirm_plan,
                            )?)
                        } else {
                            bail!(
                                "snapshot backup unbind requires --dry-run or --confirm-plan HASH"
                            )
                        }
                    }
                    SnapshotBackupCommand::Delete {
                        backup_id,
                        dry_run,
                        confirm_plan,
                    } => {
                        if dry_run {
                            print(&orchestrator.snapshot_backup_delete_plan(project, &backup_id)?)
                        } else if let Some(confirm_plan) = confirm_plan {
                            print(&orchestrator.snapshot_backup_delete(
                                project,
                                &backup_id,
                                &confirm_plan,
                            )?)
                        } else {
                            bail!(
                                "snapshot backup delete requires --dry-run or --confirm-plan HASH"
                            )
                        }
                    }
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
                        dry_run,
                        confirm_plan,
                    },
            } => {
                if !overwrite {
                    let result = orchestrator.branch_file_put(
                        project,
                        branch.as_deref(),
                        &source,
                        &destination,
                        create_dirs,
                        overwrite,
                    )?;
                    print(&result)
                } else {
                    let plan = file_overwrite_plan(
                        &orchestrator,
                        "put",
                        project,
                        branch.as_deref(),
                        &workspace,
                        &source,
                        &destination,
                        create_dirs,
                    )?;
                    if dry_run {
                        print(&plan)
                    } else {
                        verify_confirmation_plan(
                            &plan,
                            confirm_plan.as_deref(),
                            "file put --overwrite",
                        )?;
                        let result = orchestrator.branch_file_put(
                            project,
                            branch.as_deref(),
                            &source,
                            &destination,
                            create_dirs,
                            true,
                        )?;
                        print(&json!({"schema_version":1,"plan":plan,"result":result}))
                    }
                }
            }
            Command::File {
                command:
                    FileCommand::Get {
                        source,
                        destination,
                        branch,
                        create_dirs,
                        overwrite,
                        dry_run,
                        confirm_plan,
                    },
            } => {
                if !overwrite {
                    let result = orchestrator.branch_file_get(
                        project,
                        branch.as_deref(),
                        &source,
                        &destination,
                        create_dirs,
                        overwrite,
                    )?;
                    print(&result)
                } else {
                    let plan = file_overwrite_plan(
                        &orchestrator,
                        "get",
                        project,
                        branch.as_deref(),
                        &workspace,
                        &destination,
                        &source,
                        create_dirs,
                    )?;
                    if dry_run {
                        print(&plan)
                    } else {
                        verify_confirmation_plan(
                            &plan,
                            confirm_plan.as_deref(),
                            "file get --overwrite",
                        )?;
                        let result = orchestrator.branch_file_get(
                            project,
                            branch.as_deref(),
                            &source,
                            &destination,
                            create_dirs,
                            true,
                        )?;
                        print(&json!({"schema_version":1,"plan":plan,"result":result}))
                    }
                }
            }
            Command::Payload {
                command:
                    PayloadCommand::Stage {
                        source,
                        name,
                        entry,
                        branch,
                    },
            } => print(&orchestrator.payload_stage(
                project,
                branch.as_deref(),
                &source,
                &name,
                entry.as_deref(),
            )?),
            Command::Payload {
                command: PayloadCommand::List { branch },
            } => print(&orchestrator.payload_list(project, branch.as_deref())?),
            Command::Payload {
                command: PayloadCommand::Show { payload_id, branch },
            } => print(&orchestrator.payload_show(project, branch.as_deref(), &payload_id)?),
            Command::Payload {
                command: PayloadCommand::Runs { payload_id, branch },
            } => print(&orchestrator.payload_runs(project, branch.as_deref(), &payload_id)?),
            Command::Payload {
                command: PayloadCommand::RunShow { run_id, branch },
            } => print(&orchestrator.payload_run_show(project, branch.as_deref(), &run_id)?),
            Command::Payload {
                command:
                    PayloadCommand::Run {
                        payload_id,
                        argv,
                        timeout_seconds,
                        execution_profile,
                        dry_run,
                        confirm_plan,
                        branch,
                    },
            } => {
                let profile = PayloadExecutionProfile::from(execution_profile);
                if dry_run {
                    print(&orchestrator.payload_run_plan(
                        project,
                        branch.as_deref(),
                        &payload_id,
                        &argv,
                        timeout_seconds,
                        profile,
                    )?)
                } else {
                    let confirm_plan = confirm_plan.as_deref().ok_or_else(|| {
                        anyhow::anyhow!(
                            "USAGE_ERROR: payload run requires --dry-run or --confirm-plan HASH"
                        )
                    })?;
                    print(&orchestrator.payload_run_with_plan(
                        project,
                        branch.as_deref(),
                        &payload_id,
                        &argv,
                        timeout_seconds,
                        profile,
                        confirm_plan,
                    )?)
                }
            }
            Command::Payload {
                command:
                    PayloadCommand::RunRecover {
                        run_id,
                        dry_run,
                        confirm_plan,
                        branch,
                    },
            } => {
                if dry_run {
                    print(&orchestrator.payload_run_recovery_plan(
                        project,
                        branch.as_deref(),
                        &run_id,
                    )?)
                } else {
                    let confirm_plan = confirm_plan.as_deref().ok_or_else(|| {
                        anyhow::anyhow!(
                            "USAGE_ERROR: payload run-recover requires --dry-run or --confirm-plan HASH"
                        )
                    })?;
                    print(&orchestrator.payload_run_recover_with_plan(
                        project,
                        branch.as_deref(),
                        &run_id,
                        confirm_plan,
                    )?)
                }
            }
            Command::Payload {
                command:
                    PayloadCommand::Delete {
                        payload_id,
                        dry_run,
                        confirm_plan,
                        branch,
                    },
            } => {
                if dry_run {
                    print(&orchestrator.payload_delete_plan(
                        project,
                        branch.as_deref(),
                        &payload_id,
                    )?)
                } else {
                    let confirm_plan = confirm_plan.as_deref().ok_or_else(|| {
                        anyhow::anyhow!(
                            "USAGE_ERROR: payload delete requires --dry-run or --confirm-plan HASH"
                        )
                    })?;
                    print(&orchestrator.payload_delete_with_plan(
                        project,
                        branch.as_deref(),
                        &payload_id,
                        confirm_plan,
                    )?)
                }
            }
            Command::Debug {
                command: DebugCommand::Prepare { branch },
            } => print(&orchestrator.debug_prepare(project, branch.as_deref())?),
            Command::Debug {
                command:
                    DebugCommand::Guest {
                        command: DebugGuestCommand::Enable { branch },
                    },
            } => print(&orchestrator.debug_set_enabled(project, branch.as_deref(), true)?),
            Command::Debug {
                command:
                    DebugCommand::Guest {
                        command: DebugGuestCommand::Disable { branch },
                    },
            } => print(&orchestrator.debug_set_enabled(project, branch.as_deref(), false)?),
            Command::Debug {
                command:
                    DebugCommand::Guest {
                        command: DebugGuestCommand::Status { branch },
                    },
            } => print(&orchestrator.debug_status(project, branch.as_deref())?),
            Command::Debug {
                command:
                    DebugCommand::Host {
                        command:
                            DebugHostCommand::Start { branch }
                            | DebugHostCommand::Stop { branch }
                            | DebugHostCommand::Status { branch },
                    },
            } => reject_host_debugger_process_control(project, branch.as_deref()),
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
                        allow_redirect,
                    },
            } => {
                if show_credential {
                    ensure_secret_output_allowed(allow_redirect)?;
                }
                print(&orchestrator.debug_connection(
                    project,
                    branch.as_deref(),
                    show_credential,
                )?)
            }
            Command::Debug {
                command: DebugCommand::Start { branch } | DebugCommand::Stop { branch },
            } => reject_host_debugger_process_control(project, branch.as_deref()),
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

    let final_result = match (operation_session, result) {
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
                &message,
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
    };
    if let Some(relay) = &mut progress_relay {
        relay.stop();
    }
    final_result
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

fn project_list_report(store: &StateStore) -> Result<Value> {
    let current = store.current_project()?;
    let mut projects = Vec::new();
    for project_id in store.project_ids()? {
        projects.push(json!({
            "project_id":project_id,
            "selected":current.as_deref() == Some(project_id.as_str()),
            "branch_cursor":store.cursor(&project_id)?,
            "base_count":store.native_bases(&project_id)?.len(),
            "branch_count":store.native_branches(&project_id)?.len(),
        }));
    }
    Ok(json!({
        "schema_version":1,
        "kind":"project_catalog",
        "current_project":current,
        "projects":projects,
        "selection_policy":{
            "interactive":"--project, then workspace project cursor, then unique project",
            "explicit":"--project is always required",
        },
    }))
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

fn project_current_report(store: &StateStore) -> Result<Value> {
    let current = store.current_project()?;
    let branch_cursor = current
        .as_deref()
        .map(|project| store.cursor(project))
        .transpose()?
        .flatten();
    Ok(json!({
        "schema_version":1,
        "kind":"project_cursor",
        "current_project":current,
        "branch_cursor":branch_cursor,
        "next_actions":if current.is_some() {
            json!([])
        } else {
            json!(["winbranch project list", "winbranch project use <PROJECT_ID>"])
        },
    }))
}

fn reject_host_debugger_process_control(project: &str, branch: Option<&str>) -> Result<()> {
    let connection = branch.map_or_else(
        || format!("winbranch debug connection --project {project}"),
        |branch| format!("winbranch debug connection --branch {branch} --project {project}"),
    );
    bail!(
        "HOST_DEBUGGER_EXTERNAL: WinBranch configures the guest BCD and VirtualBox named-pipe transport, but it does not launch, inspect, or stop host KD/WinDbg processes; run `{connection}` and start the printed command yourself"
    )
}

fn doctor_report(
    orchestrator: &NativeOrchestrator,
    workspace: &Path,
    state_path: &Path,
    host: &HostProcessContext,
) -> Value {
    let store = orchestrator.store();
    let projects = store.project_ids().unwrap_or_default();
    let active_locks = projects
        .iter()
        .filter_map(|project| store.active_resource_locks(project).ok())
        .flatten()
        .count();
    let virtualbox = match winbranch_vbox_backend::connect_default_backend() {
        Ok(backend) => match backend.list_machines() {
            Ok(machines) => json!({
                "status":"PASS",
                "host":backend.host_environment(),
                "registered_machines":machines.len(),
            }),
            Err(error) => {
                json!({"status":"FAIL","code":"VIRTUALBOX_API_UNAVAILABLE","message":format!("{error:#}")})
            }
        },
        Err(error) => {
            json!({"status":"FAIL","code":"VIRTUALBOX_CONNECT_FAILED","message":format!("{error:#}")})
        }
    };
    let debugger = ProcessCommand::new("where.exe")
        .arg("kd.exe")
        .output()
        .ok()
        .filter(|output| output.status.success())
        .map(|output| {
            String::from_utf8_lossy(&output.stdout)
                .lines()
                .next()
                .unwrap_or_default()
                .trim()
                .to_owned()
        })
        .filter(|path| !path.is_empty());
    let additions_candidates = [
        env::var_os("VBOX_INSTALL_PATH")
            .map(PathBuf::from)
            .map(|path| path.join("VBoxGuestAdditions.iso")),
        Some(PathBuf::from(
            r"C:\Program Files\Oracle\VirtualBox\VBoxGuestAdditions.iso",
        )),
    ];
    let additions_iso = additions_candidates
        .into_iter()
        .flatten()
        .find(|path| path.is_file());
    let status = if virtualbox.get("status").and_then(Value::as_str) == Some("PASS")
        && state_path.is_file()
    {
        "READY"
    } else {
        "NEEDS_USER_ACTION"
    };
    json!({
        "schema_version":1,
        "kind":"winbranch_doctor",
        "status":status,
        "fix_applied":false,
        "workspace":{"path":workspace,"exists":workspace.is_dir(),"writable_root":"user-selected workspace"},
        "state":{"path":state_path,"exists":state_path.is_file(),"project_count":projects.len(),"current_project":store.current_project().ok().flatten()},
        "privilege":{"username":host.username,"user_sid":host.user_sid,"integrity":host.integrity_level,"elevated":host.elevated},
        "virtualbox":virtualbox,
        "guest_additions_iso":{"status":if additions_iso.is_some(){"PASS"}else{"WARN"},"path":additions_iso},
        "debugger":{"status":if debugger.is_some(){"PASS"}else{"WARN"},"path":debugger,"management":"EXTERNAL_USER_MANAGED","elevation_required_for_connection":true},
        "capacity_policy":{"default_memory_reserve_mib":4096,"snapshot_growth_reserve_gib":8,"minimum_free_after_gib":20},
        "operations":{"active_resource_locks":active_locks},
        "next_actions":if status == "READY" { json!([]) } else { json!(["resolve FAIL checks; doctor never changes host or state resources"]) },
    })
}

#[allow(clippy::too_many_arguments)]
fn file_overwrite_plan(
    orchestrator: &NativeOrchestrator,
    direction: &str,
    project: &str,
    requested_branch: Option<&str>,
    workspace: &Path,
    host_path: &Path,
    guest_path: &str,
    create_directories: bool,
) -> Result<Value> {
    let branch_id = requested_branch
        .map(str::to_owned)
        .or_else(|| {
            TARGET_SELECTION
                .lock()
                .expect("target selection lock")
                .as_ref()
                .and_then(|target| target.branch_id.clone())
        })
        .ok_or_else(|| anyhow::anyhow!("branch selection is required for file overwrite plan"))?;
    let host_path = if host_path.is_absolute() {
        host_path.to_path_buf()
    } else {
        workspace.join(host_path)
    };
    let host_evidence = filesystem_path_evidence(&host_path)?;
    if host_evidence.get("symlink").and_then(Value::as_bool) == Some(true) {
        bail!(
            "overwrite evidence rejects symbolic links: {}",
            host_path.display()
        );
    }
    if direction == "put" && host_evidence.get("exists").and_then(Value::as_bool) != Some(true) {
        bail!("file put source does not exist: {}", host_path.display());
    }
    let guest_paths = if direction == "put" {
        guest_destination_evidence_paths(guest_path, &host_evidence)?
    } else {
        vec![guest_path.to_owned()]
    };
    let guest_evidence =
        orchestrator.branch_file_guest_evidence(project, Some(&branch_id), &guest_paths)?;
    let binding = json!({
        "policy_version":"file-overwrite-v1",
        "direction":direction,
        "project":project,
        "branch_id":branch_id,
        "host_path":host_path,
        "guest_path":guest_path,
        "create_directories":create_directories,
        "host_evidence":host_evidence,
        "guest_evidence":guest_evidence,
    });
    let plan_hash = content_hash(&binding)?;
    Ok(json!({
        "schema_version":1,
        "kind":"file_overwrite_plan",
        "binding":binding,
        "plan_hash":plan_hash,
        "side_effects":["replace only existing regular files represented by the bound destination evidence", "preserve the bounded exchange root and reject reparse points"],
        "warnings":["the plan is stale if any bound host or guest file content, path kind, VM state, or materialization changes"],
        "next_actions":[format!("rerun the same file {direction} command with --overwrite --confirm-plan {plan_hash}")],
    }))
}

fn filesystem_path_evidence(path: &Path) -> Result<Value> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => {
            let modified = metadata
                .modified()
                .ok()
                .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|duration| duration.as_nanos().to_string());
            Ok(json!({
                "exists":true,
                "kind":if metadata.is_file(){"file"}else if metadata.is_dir(){"directory"}else{"other"},
                "size_bytes":metadata.len(),
                "modified_unix_nanos":modified,
                "symlink":metadata.file_type().is_symlink(),
                "sha256":if metadata.is_file(){Some(sha256_file(path)?)}else{None},
                "files":if metadata.is_dir(){Some(filesystem_tree_evidence(path)?)}else{None},
            }))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(json!({"exists":false})),
        Err(error) => Err(error.into()),
    }
}

fn filesystem_tree_evidence(root: &Path) -> Result<Vec<Value>> {
    let mut pending = vec![root.to_path_buf()];
    let mut entries = Vec::new();
    while let Some(directory) = pending.pop() {
        let mut children = std::fs::read_dir(&directory)?.collect::<Result<Vec<_>, _>>()?;
        children.sort_by_key(|entry| entry.file_name());
        for child in children.into_iter().rev() {
            let path = child.path();
            let metadata = std::fs::symlink_metadata(&path)?;
            if metadata.file_type().is_symlink() {
                bail!(
                    "overwrite evidence rejects symbolic links: {}",
                    path.display()
                );
            }
            let relative = path
                .strip_prefix(root)
                .context("host overwrite evidence escaped its selected root")?
                .to_string_lossy()
                .replace('\\', "/");
            if metadata.is_dir() {
                entries.push(json!({"relative_path":relative,"kind":"directory"}));
                pending.push(path);
            } else if metadata.is_file() {
                entries.push(json!({
                    "relative_path":relative,
                    "kind":"file",
                    "size_bytes":metadata.len(),
                    "sha256":sha256_file(&path)?,
                }));
            } else {
                bail!(
                    "overwrite evidence rejects non-file entries: {}",
                    path.display()
                );
            }
            if entries.len() > 10_000 {
                bail!("overwrite evidence exceeds the 10000 entry safety limit");
            }
        }
    }
    entries.sort_by(|left, right| {
        string_at(left.get("relative_path"), "").cmp(string_at(right.get("relative_path"), ""))
    });
    Ok(entries)
}

fn guest_destination_evidence_paths(
    guest_root: &str,
    host_evidence: &Value,
) -> Result<Vec<String>> {
    if host_evidence.get("kind").and_then(Value::as_str) != Some("directory") {
        return Ok(vec![guest_root.to_owned()]);
    }
    let mut paths = host_evidence
        .get("files")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|entry| entry.get("kind").and_then(Value::as_str) == Some("file"))
        .map(|entry| {
            let relative = entry
                .get("relative_path")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow::anyhow!("host evidence file omitted relative_path"))?;
            Ok(format!(
                "{}/{}",
                guest_root.trim_end_matches(['/', '\\']),
                relative
            ))
        })
        .collect::<Result<Vec<_>>>()?;
    if paths.is_empty() {
        paths.push(guest_root.to_owned());
    }
    Ok(paths)
}

fn verify_confirmation_plan(plan: &Value, supplied: Option<&str>, operation: &str) -> Result<()> {
    let expected = plan
        .get("plan_hash")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow::anyhow!("generated overwrite plan omitted plan_hash"))?;
    let supplied = supplied.ok_or_else(|| {
        anyhow::anyhow!("USAGE_ERROR: {operation} requires --dry-run or --confirm-plan HASH")
    })?;
    if supplied != expected {
        bail!("PLAN_STALE: expected --confirm-plan {expected}");
    }
    Ok(())
}

fn command_read_semantics(command: &Command) -> &'static str {
    match command {
        Command::Privilege { .. }
        | Command::Project {
            command: ProjectCommand::List | ProjectCommand::Current,
        }
        | Command::Credential {
            command:
                CredentialCommand::Status { .. }
                | CredentialCommand::Reveal { .. }
                | CredentialCommand::Show { .. },
        }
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
                | OperationCommand::Watch { .. },
        }
        | Command::Kb {
            command: KbCommand::Candidates { .. } | KbCommand::Status { .. },
        }
        | Command::Current
        | Command::Branch {
            command: BranchCommand::History { .. },
        }
        | Command::Artifact {
            command: ArtifactCommand::List { .. },
        }
        | Command::Snapshot {
            command:
                SnapshotCommand::List { live: false, .. }
                | SnapshotCommand::Tree { live: false, .. }
                | SnapshotCommand::Current { live: false, .. }
                | SnapshotCommand::Show { live: false, .. }
                | SnapshotCommand::Protections { .. },
        }
        | Command::Debug {
            command:
                DebugCommand::Prepare { .. }
                | DebugCommand::Connection { .. }
                | DebugCommand::Host {
                    command:
                        DebugHostCommand::Start { .. }
                        | DebugHostCommand::Stop { .. }
                        | DebugHostCommand::Status { .. },
                }
                | DebugCommand::Start { .. }
                | DebugCommand::Stop { .. },
        }
        | Command::File {
            command: FileCommand::Root { .. },
        }
        | Command::Payload {
            command:
                PayloadCommand::List { .. }
                | PayloadCommand::Show { .. }
                | PayloadCommand::Runs { .. }
                | PayloadCommand::RunShow { .. }
                | PayloadCommand::Run { dry_run: true, .. },
        } => "pure-state-read",
        Command::Doctor
        | Command::Status { .. }
        | Command::Snapshot {
            command:
                SnapshotCommand::List { live: true, .. }
                | SnapshotCommand::Tree { live: true, .. }
                | SnapshotCommand::Current { live: true, .. }
                | SnapshotCommand::Show { live: true, .. },
        }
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
        | Command::Debug {
            command:
                DebugCommand::Guest {
                    command: DebugGuestCommand::Status { .. },
                }
                | DebugCommand::Status { .. },
        }
        | Command::Artifact {
            command: ArtifactCommand::Verify { .. } | ArtifactCommand::Prune { dry_run: true, .. },
        }
        | Command::Base {
            command: BaseCommand::Destroy { dry_run: true, .. },
        }
        | Command::Branch {
            command: BranchCommand::Abandon { dry_run: true, .. },
        }
        | Command::Branch {
            command: BranchCommand::Stop { dry_run: true, .. },
        }
        | Command::File {
            command: FileCommand::Put { dry_run: true, .. } | FileCommand::Get { dry_run: true, .. },
        }
        | Command::Payload {
            command:
                PayloadCommand::RunRecover { dry_run: true, .. }
                | PayloadCommand::Delete { dry_run: true, .. },
        }
        | Command::Snapshot {
            command:
                SnapshotCommand::Checkout { dry_run: true, .. }
                | SnapshotCommand::Delete { dry_run: true, .. }
                | SnapshotCommand::Unprotect { dry_run: true, .. }
                | SnapshotCommand::Backup {
                    command:
                        SnapshotBackupCommand::Unbind { dry_run: true, .. }
                        | SnapshotBackupCommand::Delete { dry_run: true, .. },
                },
        } => "live-probe-no-persist",
        Command::Iso {
            command: IsoCommand::Scan | IsoCommand::Register { .. },
        }
        | Command::Branch {
            command: BranchCommand::Identity { .. },
        }
        | Command::Snapshot {
            command: SnapshotCommand::Reconcile { .. },
        } => "refresh-and-persist",
        _ => "mutation",
    }
}

fn command_requires_project(command: &Command) -> bool {
    !matches!(
        command,
        Command::Doctor
            | Command::Project { .. }
            | Command::Privilege { .. }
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

    if let Some(project) = store.current_project()?
        && store
            .project_ids()?
            .iter()
            .any(|candidate| candidate == &project)
    {
        return Ok(project);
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

fn configure_target_selection(
    cli: &Cli,
    store: &StateStore,
    selected_project: Option<&str>,
) -> Result<()> {
    let project_source = if !command_requires_project(&cli.command) {
        "not-applicable"
    } else if cli.project.is_some() {
        "argument"
    } else if selected_project.is_some() && store.current_project()?.as_deref() == selected_project
    {
        "workspace-project-cursor"
    } else {
        "unique-project-auto"
    };
    let branch_selection = command_branch_selection(&cli.command);
    let mut target = TargetSelection {
        project_id: selected_project.map(str::to_owned),
        project_source,
        branch_id: branch_selection
            .as_ref()
            .and_then(|selection| selection.requested)
            .map(str::to_owned),
        branch_source: branch_selection
            .as_ref()
            .and_then(|selection| selection.requested.map(|_| "argument")),
    };
    *TARGET_SELECTION.lock().expect("target selection lock") = Some(target.clone());

    if let Some(selection) = branch_selection {
        if cli.explicit && selection.required_in_explicit && selection.requested.is_none() {
            bail!(
                "USAGE_ERROR: --explicit requires --branch BRANCH_ID for this branch-scoped command; cursor selection is disabled for automation"
            );
        }
        if selection.requested.is_none()
            && let Some(project) = selected_project
        {
            target.branch_id = store.cursor(project)?;
            target.branch_source = Some(if target.branch_id.is_some() {
                "project-cursor"
            } else {
                "project-cursor-missing"
            });
        }
    }
    *TARGET_SELECTION.lock().expect("target selection lock") = Some(target);
    Ok(())
}

fn configure_syntactic_target_selection(cli: &Cli) {
    let branch = command_branch_selection(&cli.command);
    *TARGET_SELECTION.lock().expect("target selection lock") = Some(TargetSelection {
        project_id: cli.project.clone(),
        project_source: if cli.project.is_some() {
            "argument"
        } else {
            "unresolved"
        },
        branch_id: branch
            .as_ref()
            .and_then(|selection| selection.requested)
            .map(str::to_owned),
        branch_source: branch
            .as_ref()
            .and_then(|selection| selection.requested.map(|_| "argument")),
    });
}

fn enforce_explicit_branch_argument(cli: &Cli) -> Result<()> {
    if cli.explicit
        && command_branch_selection(&cli.command).is_some_and(|selection| {
            selection.required_in_explicit && selection.requested.is_none()
        })
    {
        bail!(
            "USAGE_ERROR: --explicit requires --branch BRANCH_ID for this branch-scoped command; cursor selection is disabled for automation"
        );
    }
    Ok(())
}

fn enforce_explicit_project_argument(cli: &Cli) -> Result<()> {
    if cli.explicit
        && command_requires_project(&cli.command)
        && cli
            .project
            .as_deref()
            .map(str::trim)
            .is_none_or(str::is_empty)
    {
        bail!(
            "USAGE_ERROR: --explicit requires --project PROJECT_ID for this command; global options may be placed before or after the subcommand"
        );
    }
    Ok(())
}

fn enforce_payload_explicit_intent(cli: &Cli) -> Result<()> {
    if matches!(
        &cli.command,
        Command::Payload {
            command: PayloadCommand::Stage { .. }
                | PayloadCommand::Run { .. }
                | PayloadCommand::RunRecover { .. }
                | PayloadCommand::Delete { .. }
        } | Command::Snapshot {
            command: SnapshotCommand::PayloadTest { .. }
        }
    ) && !cli.explicit
    {
        bail!(
            "USAGE_ERROR: payload stage, run, run-recover, delete, and snapshot payload-test require --explicit together with exact --project and --branch targets"
        );
    }
    Ok(())
}

#[derive(Debug, Clone, Copy)]
struct BranchSelection<'a> {
    requested: Option<&'a str>,
    required_in_explicit: bool,
}

fn command_branch_selection(command: &Command) -> Option<BranchSelection<'_>> {
    let required = |requested| {
        Some(BranchSelection {
            requested,
            required_in_explicit: true,
        })
    };
    match command {
        Command::Use { branch_id }
        | Command::Destroy {
            branch_id,
            confirm: _,
            dry_run: _,
            confirm_plan: _,
        }
        | Command::Branch {
            command: BranchCommand::Resume { branch_id },
        }
        | Command::Branch {
            command: BranchCommand::Abandon { branch_id, .. },
        }
        | Command::Branch {
            command: BranchCommand::Destroy { branch_id, .. },
        }
        | Command::Branch {
            command: BranchCommand::History { branch_id },
        } => required(Some(branch_id)),
        Command::Status { branch }
        | Command::Kb {
            command: KbCommand::Candidates { branch } | KbCommand::Status { branch },
        }
        | Command::Kb {
            command: KbCommand::Select { branch, .. } | KbCommand::Reject { branch, .. },
        }
        | Command::Branch {
            command:
                BranchCommand::Stop { branch, .. }
                | BranchCommand::Start { branch }
                | BranchCommand::Identity { branch }
                | BranchCommand::Screenshot { branch, .. }
                | BranchCommand::Powershell { branch, .. },
        }
        | Command::Snapshot {
            command:
                SnapshotCommand::List { branch, .. }
                | SnapshotCommand::Tree { branch, .. }
                | SnapshotCommand::Current { branch, .. }
                | SnapshotCommand::Show { branch, .. }
                | SnapshotCommand::Create { branch, .. }
                | SnapshotCommand::Checkout { branch, .. }
                | SnapshotCommand::Verify { branch, .. }
                | SnapshotCommand::Reconcile { branch }
                | SnapshotCommand::Delete { branch, .. }
                | SnapshotCommand::Protect { branch, .. }
                | SnapshotCommand::Protections { branch, .. }
                | SnapshotCommand::Unprotect { branch, .. }
                | SnapshotCommand::Test { branch, .. }
                | SnapshotCommand::PayloadTest { branch, .. },
        }
        | Command::Snapshot {
            command:
                SnapshotCommand::Backup {
                    command: SnapshotBackupCommand::Create { branch, .. },
                },
        }
        | Command::Agent {
            command: AgentCommand::Diagnostics { branch },
        }
        | Command::Agent {
            command:
                AgentCommand::Tcp {
                    command:
                        AgentTcpCommand::Enable { branch, .. }
                        | AgentTcpCommand::Status { branch }
                        | AgentTcpCommand::Disable { branch }
                        | AgentTcpCommand::Active { branch }
                        | AgentTcpCommand::Cancel { branch, .. }
                        | AgentTcpCommand::Journal { branch, .. },
                },
        }
        | Command::Driver {
            command: DriverCommand::Inventory { branch } | DriverCommand::Collect { branch, .. },
        }
        | Command::File {
            command:
                FileCommand::Root { branch }
                | FileCommand::Put { branch, .. }
                | FileCommand::Get { branch, .. },
        }
        | Command::Payload {
            command:
                PayloadCommand::Stage { branch, .. }
                | PayloadCommand::List { branch }
                | PayloadCommand::Show { branch, .. }
                | PayloadCommand::Runs { branch, .. }
                | PayloadCommand::RunShow { branch, .. }
                | PayloadCommand::Run { branch, .. }
                | PayloadCommand::RunRecover { branch, .. }
                | PayloadCommand::Delete { branch, .. },
        }
        | Command::Debug {
            command:
                DebugCommand::Prepare { branch }
                | DebugCommand::Guest {
                    command:
                        DebugGuestCommand::Enable { branch }
                        | DebugGuestCommand::Disable { branch }
                        | DebugGuestCommand::Status { branch },
                }
                | DebugCommand::Host {
                    command:
                        DebugHostCommand::Start { branch }
                        | DebugHostCommand::Stop { branch }
                        | DebugHostCommand::Status { branch },
                }
                | DebugCommand::Enable { branch }
                | DebugCommand::Disable { branch }
                | DebugCommand::Status { branch }
                | DebugCommand::Connection { branch, .. }
                | DebugCommand::Start { branch }
                | DebugCommand::Stop { branch },
        }
        | Command::Collect { branch }
        | Command::Artifact {
            command: ArtifactCommand::List { branch } | ArtifactCommand::Prune { branch, .. },
        } => required(branch.as_deref()),
        Command::Branch {
            command: BranchCommand::Clone { source_branch, .. },
        } => required(Some(source_branch)),
        Command::Operation {
            command: OperationCommand::List { branch },
        } if branch.is_some() => Some(BranchSelection {
            requested: branch.as_deref(),
            required_in_explicit: false,
        }),
        _ => None,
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
        Command::Project {
            command: ProjectCommand::Use { project_id },
        } => global_operation_spec(
            "project.cursor.use",
            json!({"project_id":project_id}),
            "workspace/current-project".to_owned(),
            false,
        ),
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
            command:
                BaseCommand::Destroy {
                    base_id,
                    confirm,
                    dry_run,
                    confirm_plan,
                },
        } => {
            if *dry_run {
                return Ok(None);
            }
            tracked_base_operation_spec(
                store,
                project,
                base_id,
                "base.destroy",
                json!({"base_id": base_id, "confirm": confirm, "confirm_plan":confirm_plan}),
                false,
            )?
        }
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
                BranchCommand::Abandon {
                    branch_id,
                    policy,
                    reason,
                    dry_run,
                    confirm_plan,
                },
        } => {
            if *dry_run {
                return Ok(None);
            }
            tracked_branch_operation_spec(
                store,
                project,
                Some(branch_id),
                if matches!(policy, BranchAbandonPolicyArg::Delete) {
                    "branch.destroy"
                } else {
                    "branch.abandon"
                },
                json!({
                    "branch_id":branch_id,
                    "policy":policy,
                    "reason":reason,
                    "confirm_plan":confirm_plan,
                }),
                false,
            )?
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
                    no_use,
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
                    "no_use":no_use,
                }),
                true,
            )?;
            spec.resource_keys
                .push(format!("project/{project}/branch/{name}"));
            spec.resource_keys
                .push(format!("project/{project}/branch-target-path/{name}"));
            if !*no_use {
                spec.resource_keys.push(format!("project/{project}/cursor"));
            }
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
            command:
                BranchCommand::Stop {
                    branch,
                    force,
                    dry_run,
                    confirm_plan,
                },
        } => {
            if *dry_run {
                return Ok(None);
            }
            tracked_branch_operation_spec(
                store,
                project,
                branch.as_deref(),
                "branch.stop",
                json!({"branch": branch, "force": force, "confirm_plan":confirm_plan}),
                true,
            )?
        }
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
        Command::Branch {
            command: BranchCommand::History { .. },
        }
        | Command::Artifact {
            command:
                ArtifactCommand::List { .. }
                | ArtifactCommand::Verify { .. }
                | ArtifactCommand::Prune { dry_run: true, .. },
        } => return Ok(None),
        Command::Artifact {
            command:
                ArtifactCommand::Export {
                    artifact_id,
                    destination,
                },
        } => {
            let artifact = store.artifact(artifact_id)?.ok_or_else(|| {
                anyhow::anyhow!("ARTIFACT_NOT_FOUND: artifact {artifact_id:?} does not exist")
            })?;
            if artifact.project_id != project {
                bail!(
                    "ARTIFACT_PROJECT_MISMATCH: artifact {artifact_id} belongs to project {}",
                    artifact.project_id
                );
            }
            TrackedOperationSpec {
                project_id: project.to_owned(),
                branch_id: Some(artifact.branch_id.clone()),
                operation: "artifact.export",
                request: json!({"artifact_id":artifact_id,"destination":destination}),
                previous_lifecycle: None,
                resource_keys: vec![
                    format!("artifact/{artifact_id}"),
                    format!("artifact-export/{}", content_hash(&json!(destination))?),
                ],
                cancellable: true,
            }
        }
        Command::Artifact {
            command:
                ArtifactCommand::Prune {
                    branch,
                    dry_run: false,
                    confirm_plan,
                },
        } => {
            let branch_id = branch.clone().or(store.cursor(project)?).ok_or_else(|| {
                anyhow::anyhow!("project {project:?} has no current branch cursor")
            })?;
            TrackedOperationSpec {
                project_id: project.to_owned(),
                branch_id: Some(branch_id.clone()),
                operation: "artifact.prune",
                request: json!({"branch":branch_id,"confirm_plan":confirm_plan}),
                previous_lifecycle: None,
                resource_keys: vec![format!("project/{project}/artifact-history/{branch_id}")],
                cancellable: false,
            }
        }
        Command::Snapshot { command } => match command {
            SnapshotCommand::List { .. }
            | SnapshotCommand::Tree { .. }
            | SnapshotCommand::Current { .. }
            | SnapshotCommand::Show { .. }
            | SnapshotCommand::Checkout { dry_run: true, .. }
            | SnapshotCommand::Delete { dry_run: true, .. }
            | SnapshotCommand::Protections { .. }
            | SnapshotCommand::Unprotect { dry_run: true, .. }
            | SnapshotCommand::Backup {
                command:
                    SnapshotBackupCommand::Unbind { dry_run: true, .. }
                    | SnapshotBackupCommand::Delete { dry_run: true, .. },
            } => return Ok(None),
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
            SnapshotCommand::PayloadTest {
                reference,
                source,
                name,
                entry,
                argv,
                timeout_seconds,
                execution_profile,
                results,
                branch,
            } => {
                let mut spec = tracked_branch_operation_spec(
                    store,
                    project,
                    branch.as_deref(),
                    "snapshot.payload-test",
                    json!({
                        "branch":branch,
                        "reference":reference,
                        "source":source,
                        "name":name,
                        "entry":entry,
                        "argv":argv,
                        "timeout_seconds":timeout_seconds,
                        "execution_profile":PayloadExecutionProfile::from(*execution_profile).as_str(),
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
            SnapshotCommand::Backup {
                command:
                    SnapshotBackupCommand::Unbind {
                        backup_id,
                        dry_run: false,
                        confirm_plan,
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
                TrackedOperationSpec {
                    project_id: project.to_owned(),
                    branch_id: Some(instance.branch_id),
                    operation: "snapshot.backup.unbind",
                    request: json!({
                        "backup_id":backup_id,
                        "confirm_plan":confirm_plan,
                    }),
                    previous_lifecycle: None,
                    resource_keys: vec![
                        format!("snapshot-backup/{backup_id}"),
                        format!(
                            "project/{project}/branch-instance/{}/snapshots",
                            instance.branch_instance_id
                        ),
                    ],
                    cancellable: false,
                }
            }
            SnapshotCommand::Backup {
                command:
                    SnapshotBackupCommand::Delete {
                        backup_id,
                        dry_run: false,
                        confirm_plan,
                    },
            } => {
                let backup = store.snapshot_backup(backup_id)?.ok_or_else(|| {
                    anyhow::anyhow!("snapshot backup {backup_id:?} does not exist")
                })?;
                if backup.deleted_at.is_some() {
                    bail!("SNAPSHOT_BACKUP_DELETED: backup {backup_id} is already deleted");
                }
                let instance = store
                    .branch_instance(&backup.branch_instance_id)?
                    .ok_or_else(|| anyhow::anyhow!("backup source branch instance is missing"))?;
                if instance.project_id != project {
                    bail!(
                        "backup {backup_id} belongs to project {}",
                        instance.project_id
                    );
                }
                let mut resource_keys = vec![format!("snapshot-backup/{backup_id}")];
                if let Some(machine_id) = backup
                    .manifest
                    .get("backup_machine_id")
                    .and_then(Value::as_str)
                {
                    resource_keys.push(format!("vm/{machine_id}"));
                }
                if let Some(destination_root) = backup
                    .manifest
                    .get("destination_root")
                    .and_then(Value::as_str)
                {
                    resource_keys.push(format!(
                        "backup-destination/{}",
                        content_hash(&json!(destination_root))?
                    ));
                }
                TrackedOperationSpec {
                    project_id: project.to_owned(),
                    branch_id: Some(instance.branch_id),
                    operation: "snapshot.backup.delete",
                    request: json!({
                        "backup_id":backup_id,
                        "confirm_plan":confirm_plan,
                    }),
                    previous_lifecycle: None,
                    resource_keys,
                    cancellable: false,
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
                    dry_run,
                    confirm_plan,
                },
        } => {
            if *dry_run {
                return Ok(None);
            }
            tracked_branch_operation_spec(
                store,
                project,
                branch.as_deref(),
                "file.put",
                json!({"branch": branch, "source": source, "destination": destination, "create_dirs": create_dirs, "overwrite": overwrite, "confirm_plan":confirm_plan}),
                true,
            )?
        }
        Command::File {
            command:
                FileCommand::Get {
                    source,
                    destination,
                    branch,
                    create_dirs,
                    overwrite,
                    dry_run,
                    confirm_plan,
                },
        } => {
            if *dry_run {
                return Ok(None);
            }
            tracked_branch_operation_spec(
                store,
                project,
                branch.as_deref(),
                "file.get",
                json!({"branch": branch, "source": source, "destination": destination, "create_dirs": create_dirs, "overwrite": overwrite, "confirm_plan":confirm_plan}),
                true,
            )?
        }
        Command::Payload {
            command:
                PayloadCommand::Stage {
                    source,
                    name,
                    entry,
                    branch,
                },
        } => tracked_branch_operation_spec(
            store,
            project,
            branch.as_deref(),
            "payload.stage",
            json!({"branch":branch,"source":source,"name":name,"entry":entry}),
            true,
        )?,
        Command::Payload {
            command:
                PayloadCommand::Run {
                    payload_id,
                    argv,
                    timeout_seconds,
                    execution_profile,
                    dry_run,
                    confirm_plan,
                    branch,
                },
        } => {
            if *dry_run || confirm_plan.is_none() {
                return Ok(None);
            }
            let mut spec = tracked_branch_operation_spec(
                store,
                project,
                branch.as_deref(),
                "payload.run",
                json!({
                    "branch":branch,
                    "payload_id":payload_id,
                    "argv":argv,
                    "timeout_seconds":timeout_seconds,
                    "execution_profile":PayloadExecutionProfile::from(*execution_profile).as_str(),
                    "confirm_plan":confirm_plan,
                }),
                true,
            )?;
            spec.resource_keys
                .push(format!("project/{project}/payload/{payload_id}"));
            spec
        }
        Command::Payload {
            command:
                PayloadCommand::RunRecover {
                    run_id,
                    dry_run,
                    confirm_plan,
                    branch,
                },
        } => {
            if *dry_run || confirm_plan.is_none() {
                return Ok(None);
            }
            let mut spec = tracked_branch_operation_spec(
                store,
                project,
                branch.as_deref(),
                "payload.run.recover",
                json!({
                    "branch":branch,
                    "run_id":run_id,
                    "confirm_plan":confirm_plan,
                }),
                false,
            )?;
            spec.resource_keys
                .push(format!("project/{project}/payload-run/{run_id}"));
            spec
        }
        Command::Payload {
            command:
                PayloadCommand::Delete {
                    payload_id,
                    dry_run,
                    confirm_plan,
                    branch,
                },
        } => {
            if *dry_run || confirm_plan.is_none() {
                return Ok(None);
            }
            let mut spec = tracked_branch_operation_spec(
                store,
                project,
                branch.as_deref(),
                "payload.delete",
                json!({
                    "branch":branch,
                    "payload_id":payload_id,
                    "confirm_plan":confirm_plan,
                }),
                true,
            )?;
            spec.resource_keys
                .push(format!("project/{project}/payload/{payload_id}"));
            spec
        }
        Command::Debug {
            command:
                DebugCommand::Guest {
                    command: DebugGuestCommand::Enable { branch },
                },
        } => tracked_branch_operation_spec(
            store,
            project,
            branch.as_deref(),
            "debug.guest.enable",
            json!({"branch": branch}),
            true,
        )?,
        Command::Debug {
            command:
                DebugCommand::Guest {
                    command: DebugGuestCommand::Disable { branch },
                },
        } => tracked_branch_operation_spec(
            store,
            project,
            branch.as_deref(),
            "debug.guest.disable",
            json!({"branch": branch}),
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
        Command::Doctor
        | Command::Project {
            command: ProjectCommand::List | ProjectCommand::Current,
        }
        | Command::Privilege { .. }
        | Command::Credential {
            command:
                CredentialCommand::Status { .. }
                | CredentialCommand::Reveal { .. }
                | CredentialCommand::Show { .. },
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
        | Command::Payload {
            command:
                PayloadCommand::List { .. }
                | PayloadCommand::Show { .. }
                | PayloadCommand::Runs { .. }
                | PayloadCommand::RunShow { .. },
        }
        | Command::Debug {
            command:
                DebugCommand::Prepare { .. }
                | DebugCommand::Guest {
                    command: DebugGuestCommand::Status { .. },
                }
                | DebugCommand::Host {
                    command:
                        DebugHostCommand::Start { .. }
                        | DebugHostCommand::Stop { .. }
                        | DebugHostCommand::Status { .. },
                }
                | DebugCommand::Status { .. }
                | DebugCommand::Connection { .. }
                | DebugCommand::Start { .. }
                | DebugCommand::Stop { .. },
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
    machine_error_code(message).unwrap_or_else(|| "OPERATION_FAILED".to_owned())
}

fn machine_error_code(message: &str) -> Option<String> {
    message
        .split(|value: char| {
            value.is_whitespace()
                || matches!(value, ':' | ';' | ',' | '(' | ')' | '[' | ']' | '{' | '}')
        })
        .map(|value| {
            value.trim_matches(|value: char| !value.is_ascii_alphanumeric() && value != '_')
        })
        .find(|candidate| {
            candidate.contains('_')
                && candidate.len() >= 5
                && candidate.chars().all(|value| {
                    value.is_ascii_uppercase() || value.is_ascii_digit() || value == '_'
                })
        })
        .map(str::to_owned)
}

fn cli_error_envelope(message: &str) -> CliErrorEnvelope {
    let code = machine_error_code(message).unwrap_or_else(|| "PRECONDITION_FAILED".to_owned());
    let (category, retryable, safe_state) = error_catalog(&code);
    let operation_id = ERROR_OPERATION_ID
        .lock()
        .expect("error operation lock")
        .clone();
    let target = TARGET_SELECTION
        .lock()
        .expect("target selection lock")
        .clone();
    let next_actions =
        cli_error_next_actions(&code, message, operation_id.as_deref(), target.as_ref());
    let locale = *OUTPUT_LOCALE.lock().expect("output locale lock");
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

fn cli_error_details(message: &str) -> BTreeMap<String, String> {
    const KEYS: &[&str] = &[
        "run",
        "disposable_branch",
        "disposable_instance",
        "disposable_status",
        "result",
        "result_root",
        "recovery",
        "receipt",
        "operation",
        "supported",
        "alternatives",
    ];
    message
        .split_whitespace()
        .filter_map(|part| {
            let (key, value) = part.split_once('=')?;
            KEYS.contains(&key).then(|| {
                (
                    key.to_owned(),
                    value
                        .trim_matches(|character: char| matches!(character, ',' | ';'))
                        .to_owned(),
                )
            })
        })
        .collect()
}

fn error_catalog(code: &str) -> (&'static str, bool, &'static str) {
    if code == "USAGE_ERROR" {
        return ("usage", false, "NO_SIDE_EFFECTS_STARTED");
    }
    if code == "BUSY"
        || code.ends_with("_BUSY")
        || matches!(code, "RESOURCE_LOCKED" | "OPERATION_LOCKED")
    {
        return ("busy", true, "CURRENT_OWNER_RETAINS_RESOURCE");
    }
    if operation_error_is_retryable(code) {
        return ("transient", true, "CHECK_STATUS_BEFORE_RETRY");
    }
    if code.contains("INVARIANT")
        || code.contains("IMMUTABLE")
        || code == "MATERIALIZATION_HEAD_CHANGED"
    {
        return ("invariant", false, "PRESERVE_STATE_AND_EVIDENCE");
    }
    if matches!(
        code,
        "MATERIALIZATION_PENDING"
            | "MATERIALIZATION_DRIFTED"
            | "NEEDS_USER_ACTION"
            | "RESULT_EXPORT_REQUIRED"
            | "REVERT_REQUIRED"
            | "CLEANUP_REQUIRED"
            | "SNAPSHOT_TEST_FAILED"
            | "SECRET_REDIRECT_BLOCKED"
            | "HOST_DEBUGGER_EXTERNAL"
            | "PAYLOAD_RUN_BLOCKED"
            | "PAYLOAD_VM_NOT_RUNNING"
            | "PAYLOAD_MATERIALIZATION_STALE"
            | "PAYLOAD_CONTENT_DRIFT"
            | "PAYLOAD_EXECUTION_FAILED"
            | "RECOVERY_REQUIRES_DESTROYED_TARGET"
    ) {
        return (
            "user-action",
            false,
            "FOLLOW_NEXT_ACTION_WITH_PRESERVED_EVIDENCE",
        );
    }
    ("precondition", false, "NO_UNCONFIRMED_SIDE_EFFECTS")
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

fn cli_error_next_actions(
    code: &str,
    message: &str,
    operation_id: Option<&str>,
    target: Option<&TargetSelection>,
) -> Vec<String> {
    let mut actions = Vec::new();
    let project = target.and_then(|value| value.project_id.as_deref());
    let branch = target.and_then(|value| value.branch_id.as_deref());
    let branch_args = match (branch, project) {
        (Some(branch), Some(project)) => format!("--branch {branch} --project {project}"),
        (None, Some(project)) => format!("--project {project}"),
        _ => String::new(),
    };
    match code {
        "MATERIALIZATION_PENDING" => {
            actions.push(format!("winbranch snapshot current {branch_args}").trim().to_owned());
            actions.push(format!("winbranch snapshot verify {branch_args}").trim().to_owned());
        }
        "MATERIALIZATION_DRIFTED" | "MATERIALIZATION_HEAD_CHANGED" => {
            actions.push(format!("winbranch snapshot current --live {branch_args}").trim().to_owned());
            actions.push(format!("winbranch snapshot reconcile {branch_args}").trim().to_owned());
        }
        "SNAPSHOT_DELETE_CURRENT"
        | "SNAPSHOT_DELETE_HAS_CHILDREN"
        | "SNAPSHOT_DELETE_CURRENT_ANCESTOR" => {
            actions.push(format!("winbranch snapshot tree --live {branch_args}").trim().to_owned());
        }
        "SNAPSHOT_DELETE_PROTECTED" | "SNAPSHOT_DELETE_CLONE_DEPENDENCY" | "SNAPSHOT_PROTECTED" => {
            actions.push(format!("winbranch snapshot protections <SNAPSHOT> {branch_args}").trim().to_owned());
            actions.push(format!("winbranch snapshot unprotect <SNAPSHOT> --dry-run {branch_args}").trim().to_owned());
            if let Some(backup_id) = backup_required_reference_from_message(message) {
                actions.push(
                    format!(
                        "winbranch snapshot backup unbind {backup_id} --dry-run{}",
                        project.map_or(String::new(), |project| format!(" --project {project}"))
                    )
                    .trim()
                    .to_owned(),
                );
            }
        }
        "SNAPSHOT_TREE_LIMIT_EXCEEDED" => {
            actions.push(format!("winbranch snapshot current {branch_args}").trim().to_owned());
            actions.push(format!("winbranch snapshot reconcile {branch_args}").trim().to_owned());
        }
        "PLAN_STALE" => actions.push("repeat the command's --dry-run and use only the new --confirm-plan hash".to_owned()),
        "RESULT_EXPORT_REQUIRED" | "REVERT_REQUIRED" | "CLEANUP_REQUIRED" | "SNAPSHOT_TEST_FAILED" => {
            if let Some(test_run_id) = key_value_from_message(message, "run") {
                actions.push(format!(
                    "winbranch snapshot test-recover {test_run_id}{}",
                    project.map_or(String::new(), |project| format!(" --project {project}"))
                ));
            }
        }
        "RECOVERY_REQUIRES_DESTROYED_TARGET" => {
            if let (Some(branch), Some(project)) = (branch, project) {
                actions.push(format!("winbranch branch destroy {branch} --dry-run --project {project}"));
            }
        }
        "OPERATION_RESUME_UNSUPPORTED" => {
            actions.push("winbranch operation show <OPERATION_ID>".to_owned());
            actions.push("snapshot test failures use `winbranch snapshot test-recover <TEST_RUN_ID>`; policy and artifact mutations must be replanned with their documented --dry-run command".to_owned());
        }
        "FILE_OVERWRITE_PLAN_REQUIRES_RUNNING" => {
            if let (Some(branch), Some(project)) = (branch, project) {
                actions.push(format!(
                    "winbranch branch start --branch {branch} --project {project}"
                ));
                actions.push(format!(
                    "repeat the file --overwrite --dry-run command for branch {branch} after it is Running"
                ));
            }
        }
        "PAYLOAD_RUN_BLOCKED" => {
            actions.push(
                "rerun `payload run --dry-run` with the exact explicit unrestricted profile you intend to authorize"
                    .to_owned(),
            );
        }
        "PAYLOAD_VM_NOT_RUNNING" => {
            if let (Some(branch), Some(project)) = (branch, project) {
                actions.push(format!(
                    "winbranch branch start --branch {branch} --explicit --project {project}"
                ));
            }
        }
        "PAYLOAD_MATERIALIZATION_STALE" => {
            actions.push(
                "stage a new payload against the current VERIFIED materialization".to_owned(),
            );
        }
        "PAYLOAD_CONTENT_DRIFT" => {
            actions.push(
                "do not execute the drifted payload; stage a new payload and use its new ID"
                    .to_owned(),
            );
        }
        "PAYLOAD_EXECUTION_FAILED" => {
            actions.push(
                "inspect branch status and the payload run receipt before retrying; the guest may have crashed, rebooted, or disconnected"
                    .to_owned(),
            );
        }
        "HOST_DEBUGGER_EXTERNAL" => {
            actions.push(
                format!("winbranch debug connection {branch_args}")
                    .trim()
                    .to_owned(),
            );
            actions.push(
                "run and control the printed KD/WinDbg command yourself from the required host context"
                    .to_owned(),
            );
        }
        "BRANCH_ARCHIVE_REQUIRES_COLD" => {
            if let (Some(branch), Some(project)) = (branch, project) {
                actions.push(format!(
                    "winbranch branch stop --branch {branch} --project {project}"
                ));
            }
        }
        "SECRET_REDIRECT_BLOCKED" => actions.push(
            "rerun in an interactive terminal, or pass --allow-redirect only for an explicitly protected destination"
                .to_owned(),
        ),
        _ => {}
    }
    if let Some(operation_id) = operation_id {
        actions.push(format!("winbranch operation show {operation_id}"));
    }
    if let Some(project) = project {
        actions.push(format!("winbranch status --project {project} --json"));
    }
    actions.sort();
    actions.dedup();
    actions
}

fn key_value_from_message<'a>(message: &'a str, key: &str) -> Option<&'a str> {
    let prefix = format!("{key}=");
    message
        .split_whitespace()
        .find_map(|part| part.strip_prefix(&prefix))
        .map(|value| value.trim_matches(|character: char| matches!(character, ',' | ';')))
}

fn backup_required_reference_from_message(message: &str) -> Option<&str> {
    let tail = message.split_once("BACKUP_REQUIRED:")?.1;
    let end = tail
        .find(|character: char| {
            !(character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '.'))
        })
        .unwrap_or(tail.len());
    (end != 0).then_some(&tail[..end])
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
        "RESULT_EXPORT_REQUIRED" => "TEST_MANIFEST_PRESERVED_TARGET_QUARANTINED",
        "REVERT_REQUIRED" => "TEST_RESULT_PRESERVED_TARGET_REVERT_REQUIRED",
        "CLEANUP_REQUIRED" => "TEST_RESULT_PRESERVED_TARGET_CLEANUP_REQUIRED",
        "SNAPSHOT_TEST_FAILED" => "TEST_RESULT_COMMITTED_TARGET_DESTROYED",
        "PLAN_STALE" => "NO_UNCONFIRMED_SIDE_EFFECTS",
        "PAYLOAD_EXECUTION_FAILED" => "PAYLOAD_RESULT_RECORDED_GUEST_STATE_REQUIRES_INSPECTION",
        _ => "CHECK_STATUS_BEFORE_RETRY",
    }
}

fn operation_failure_next_actions(
    error_code: &str,
    message: &str,
    operation_id: &str,
    project: &str,
    branch_id: Option<&str>,
) -> Value {
    let target = TargetSelection {
        project_id: Some(project.to_owned()),
        project_source: "operation-record",
        branch_id: branch_id.map(str::to_owned),
        branch_source: branch_id.map(|_| "operation-record"),
    };
    let mut actions =
        cli_error_next_actions(error_code, message, Some(operation_id), Some(&target));
    if error_code == "BRANCH_RESUME_REQUIRED"
        && let Some(branch_id) = branch_id
    {
        actions.push(format!(
            "winbranch branch resume {branch_id} --project {project}"
        ));
    }
    actions.sort();
    actions.dedup();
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
                "stage":operation_stage_value(&operation.checkpoint, &operation.status.to_string()),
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

#[derive(Debug, Clone, Copy)]
enum ProgressOutputMode {
    Human,
    Jsonl,
}

struct OperationProgressRelay {
    stop: Sender<()>,
    worker: Option<JoinHandle<()>>,
}

impl OperationProgressRelay {
    fn spawn(database_path: &Path, operation_id: String, mode: ProgressOutputMode) -> Result<Self> {
        let store = StateStore::open(database_path)?;
        let (stop, receiver) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            let mut checkpoint = String::new();
            let mut event_sequence = 0_u32;
            let mut emit = |store: &StateStore| -> bool {
                let Ok(Some(operation)) = store.operation(&operation_id) else {
                    return false;
                };
                if operation.checkpoint != checkpoint {
                    checkpoint = operation.checkpoint.clone();
                    emit_progress(
                        mode,
                        &operation_id,
                        "checkpoint",
                        &checkpoint,
                        &operation.status.to_string(),
                        operation_stage_value(&checkpoint, &operation.status.to_string()),
                        Value::Null,
                    );
                }
                if let Ok(events) = store.operation_events(&operation_id) {
                    let previous_sequence = event_sequence;
                    for event in events
                        .into_iter()
                        .filter(|event| event.sequence > previous_sequence)
                    {
                        event_sequence = event.sequence;
                        emit_progress(
                            mode,
                            &operation_id,
                            "journal",
                            &event.checkpoint,
                            &operation.status.to_string(),
                            operation_stage_value(&event.checkpoint, &operation.status.to_string()),
                            event.payload,
                        );
                    }
                }
                matches!(
                    operation.status,
                    OperationStatus::Succeeded
                        | OperationStatus::Failed
                        | OperationStatus::Interrupted
                )
            };
            loop {
                if emit(&store) {
                    return;
                }
                match receiver.recv_timeout(std::time::Duration::from_millis(200)) {
                    Ok(()) | Err(RecvTimeoutError::Disconnected) => {
                        let _ = emit(&store);
                        return;
                    }
                    Err(RecvTimeoutError::Timeout) => {}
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

fn emit_progress(
    mode: ProgressOutputMode,
    operation_id: &str,
    source: &str,
    checkpoint: &str,
    status: &str,
    stage: Value,
    payload: Value,
) {
    let payload = redact_progress_value(payload);
    match mode {
        ProgressOutputMode::Human => eprintln!(
            "Progress: {} — {}",
            string_at(stage.get("name"), checkpoint),
            string_at(stage.get("expected_next"), status)
        ),
        ProgressOutputMode::Jsonl => eprintln!(
            "{}",
            serde_json::to_string(&json!({
                "schema_version":1,
                "kind":"winbranch_progress",
                "operation_id":operation_id,
                "source":source,
                "checkpoint":checkpoint,
                "status":status,
                "stage":stage,
                "payload":payload,
                "emitted_at":Utc::now(),
            }))
            .expect("progress event must serialize")
        ),
    }
}

fn redact_progress_value(value: Value) -> Value {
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
                            redact_progress_value(value)
                        },
                    )
                })
                .collect(),
        ),
        Value::Array(values) => {
            Value::Array(values.into_iter().map(redact_progress_value).collect())
        }
        scalar => scalar,
    }
}

fn operation_stage_value(checkpoint: &str, status: &str) -> Value {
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
        "name":name,
        "checkpoint":checkpoint,
        "expected_next":expected_next,
    })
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
    external_debugger_connection: &'static str,
}

impl PrivilegeStatusReport {
    fn new(current: HostProcessContext) -> Self {
        Self {
            current,
            virtualbox_control: "NON_ELEVATED_ONLY: ISO, VM, Guest Control, NAT NIC1, and serial UART commands",
            external_debugger_connection: "USER_MANAGED: use debug connection to print an elevated KD/WinDbg command; WinBranch never launches, inspects, or stops that process",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PrivilegeRequirement {
    Any,
    NonElevatedVirtualBox,
}

fn privilege_requirement(command: &Command) -> PrivilegeRequirement {
    match command {
        Command::Privilege { .. } => PrivilegeRequirement::Any,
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
        | Command::Branch {
            command:
                BranchCommand::Create { .. }
                | BranchCommand::Clone { .. }
                | BranchCommand::Resume { .. }
                | BranchCommand::Abandon { .. }
                | BranchCommand::Stop { .. }
                | BranchCommand::Start { .. }
                | BranchCommand::Identity { .. }
                | BranchCommand::Screenshot { .. }
                | BranchCommand::Powershell { .. }
                | BranchCommand::Destroy { .. },
        }
        | Command::Snapshot {
            command:
                SnapshotCommand::Create { .. }
                | SnapshotCommand::Checkout { .. }
                | SnapshotCommand::Verify { .. }
                | SnapshotCommand::Reconcile { .. }
                | SnapshotCommand::Delete { .. }
                | SnapshotCommand::Test { .. }
                | SnapshotCommand::PayloadTest { .. }
                | SnapshotCommand::Backup {
                    command:
                        SnapshotBackupCommand::Create { .. }
                        | SnapshotBackupCommand::Verify { .. }
                        | SnapshotBackupCommand::Delete { .. },
                },
        }
        | Command::Agent { .. }
        | Command::Status { .. }
        | Command::Driver { .. }
        | Command::File {
            command: FileCommand::Put { .. } | FileCommand::Get { .. },
        }
        | Command::Payload {
            command:
                PayloadCommand::Stage { .. }
                | PayloadCommand::RunRecover { .. }
                | PayloadCommand::Delete { .. },
        }
        | Command::Collect { .. }
        | Command::Destroy { .. }
        | Command::Operation {
            command: OperationCommand::Resume { .. },
        } => true,
        Command::Payload {
            command: PayloadCommand::Run { dry_run, .. },
        } => !dry_run,
        Command::Debug { command } => matches!(
            command,
            DebugCommand::Guest { .. }
                | DebugCommand::Enable { .. }
                | DebugCommand::Disable { .. }
                | DebugCommand::Status { .. }
        ),
        Command::Doctor
        | Command::Project { .. }
        | Command::Privilege { .. }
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
        | Command::Artifact { .. }
        | Command::File {
            command: FileCommand::Root { .. },
        }
        | Command::Payload {
            command:
                PayloadCommand::List { .. }
                | PayloadCommand::Show { .. }
                | PayloadCommand::Runs { .. }
                | PayloadCommand::RunShow { .. },
        }
        | Command::Branch {
            command: BranchCommand::History { .. },
        }
        | Command::Snapshot {
            command:
                SnapshotCommand::List { live: false, .. }
                | SnapshotCommand::Tree { live: false, .. }
                | SnapshotCommand::Current { live: false, .. }
                | SnapshotCommand::Show { live: false, .. }
                | SnapshotCommand::Protect { .. }
                | SnapshotCommand::Protections { .. }
                | SnapshotCommand::Unprotect { .. }
                | SnapshotCommand::Backup {
                    command: SnapshotBackupCommand::Unbind { .. },
                }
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

fn ensure_secret_output_allowed(allow_redirect: bool) -> Result<()> {
    if !std::io::stdout().is_terminal() && !allow_redirect {
        bail!(
            "SECRET_REDIRECT_BLOCKED: stdout is not an interactive terminal; rerun interactively or pass --allow-redirect only after protecting the destination"
        );
    }
    Ok(())
}

fn print<T: Serialize>(value: &T) -> Result<()> {
    let value = value_with_target_selection(serde_json::to_value(value)?);
    if !JSON_OUTPUT.load(Ordering::Relaxed) {
        let summary = human_summary(&value).unwrap_or_else(|| generic_human_summary(&value));
        let summary = human_with_target_selection(summary);
        if VERBOSE_OUTPUT.load(Ordering::Relaxed) {
            println!(
                "{summary}\n\nStructured details:\n{}",
                serde_json::to_string_pretty(&value)?
            );
        } else {
            println!("{summary}");
        }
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
    let value = value_with_target_selection(serde_json::to_value(value)?);
    if JSON_OUTPUT.load(Ordering::Relaxed) {
        println!("{}", serde_json::to_string_pretty(&value)?);
    } else {
        let summary = human_with_target_selection(snapshot_view_summary(&value, kind)?);
        if VERBOSE_OUTPUT.load(Ordering::Relaxed) {
            println!(
                "{summary}\n\nStructured details:\n{}",
                serde_json::to_string_pretty(&value)?
            );
        } else {
            println!("{summary}");
        }
    }
    Ok(())
}

fn print_snapshot_show(value: &Value) -> Result<()> {
    let value = value_with_target_selection(value.clone());
    if JSON_OUTPUT.load(Ordering::Relaxed) {
        println!("{}", serde_json::to_string_pretty(&value)?);
    } else {
        let summary = human_with_target_selection(snapshot_show_summary(&value)?);
        if VERBOSE_OUTPUT.load(Ordering::Relaxed) {
            println!(
                "{summary}\n\nStructured details:\n{}",
                serde_json::to_string_pretty(&value)?
            );
        } else {
            println!("{summary}");
        }
    }
    Ok(())
}

fn value_with_target_selection(mut value: Value) -> Value {
    let mut target = TARGET_SELECTION
        .lock()
        .expect("target selection lock")
        .clone();
    if let (Some(object), Some(target)) = (value.as_object_mut(), target.as_mut()) {
        if target.branch_id.is_none() {
            target.branch_id = object
                .get("branch_id")
                .or_else(|| object.get("target_branch_id"))
                .or_else(|| object.get("source_branch_id"))
                .or_else(|| {
                    object
                        .get("artifact")
                        .and_then(|value| value.get("branch_id"))
                })
                .or_else(|| object.get("plan").and_then(|value| value.get("branch_id")))
                .and_then(Value::as_str)
                .map(str::to_owned);
            if target.branch_id.is_some() {
                target.branch_source = Some("resolved-resource");
            }
        }
        object.insert(
            "target_selection".to_owned(),
            serde_json::to_value(&target).expect("target selection must serialize"),
        );
        object.insert(
            "output_context".to_owned(),
            json!({
                "schema_version":1,
                "read_semantics":*READ_SEMANTICS.lock().expect("read semantics lock"),
                "locale":*OUTPUT_LOCALE.lock().expect("output locale lock"),
                "human_mode":if VERBOSE_OUTPUT.load(Ordering::Relaxed){"verbose"}else{"concise"},
            }),
        );
    }
    if let Some(target) = target {
        *TARGET_SELECTION.lock().expect("target selection lock") = Some(target);
    }
    value
}

fn human_with_target_selection(summary: String) -> String {
    let semantics = *READ_SEMANTICS.lock().expect("read semantics lock");
    let prefix = TARGET_SELECTION
        .lock()
        .expect("target selection lock")
        .as_ref()
        .map(|target| format!("Target selection: {}\n", target_selection_summary(target)))
        .unwrap_or_default();
    format!("{prefix}Read semantics: {semantics}\n{summary}")
}

fn target_selection_summary(target: &TargetSelection) -> String {
    let project = target.project_id.as_deref().unwrap_or("-");
    let branch = target.branch_id.as_deref().unwrap_or("-");
    let branch_source = target.branch_source.unwrap_or("not-applicable");
    format!(
        "project={project} ({}) branch={branch} ({branch_source})",
        target.project_source
    )
}

fn generic_human_summary(value: &Value) -> String {
    match value {
        Value::Object(object) => {
            let title = object
                .get("kind")
                .or_else(|| object.get("resource_kind"))
                .or_else(|| object.get("operation"))
                .and_then(Value::as_str)
                .unwrap_or("WinBranch result");
            let mut lines = vec![format!("Result: {title}")];
            const PREFERRED: &[&str] = &[
                "status",
                "outcome",
                "project",
                "project_id",
                "branch_id",
                "base_id",
                "resource_id",
                "vm_uuid",
                "operation_id",
                "current_project",
                "current_branch",
                "branch_cursor",
                "cleanup_complete",
                "plan_hash",
                "next_step",
            ];
            for key in PREFERRED {
                if let Some(value) = object.get(*key)
                    && !value.is_null()
                    && !value.is_object()
                    && !value.is_array()
                {
                    lines.push(format!(
                        "{}: {}",
                        key.replace('_', " "),
                        compact_value(value)
                    ));
                }
            }
            for (key, value) in object {
                if value.is_array() && !PREFERRED.contains(&key.as_str()) {
                    lines.push(format!(
                        "{}: {} item(s)",
                        key.replace('_', " "),
                        value.as_array().map_or(0, Vec::len)
                    ));
                }
            }
            if let Some(actions) = object.get("next_actions").and_then(Value::as_array) {
                for action in actions.iter().filter_map(Value::as_str) {
                    lines.push(format!("Next: {action}"));
                }
            }
            lines.push("Use --verbose for structured details or --json for the complete automation payload.".to_owned());
            lines.join("\n")
        }
        Value::Array(values) => format!(
            "Result: {} item(s)\nUse --verbose or --json for complete details.",
            values.len()
        ),
        scalar => format!("Result: {}", compact_value(scalar)),
    }
}

fn compact_value(value: &Value) -> String {
    match value {
        Value::String(value) => value.clone(),
        Value::Null => "-".to_owned(),
        other => other.to_string(),
    }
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

    if object.contains_key("backup_id")
        && object.get("policy_version").and_then(Value::as_str) == Some("snapshot-backup-delete-v1")
        && object.contains_key("plan_hash")
        && !object.contains_key("receipt")
    {
        let blockers = object
            .get("blockers")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let mut lines = vec![
            "Snapshot backup delete plan (no changes made)".to_owned(),
            format!(
                "Project / branch: {} / {}",
                string_at(object.get("project"), "-"),
                string_at(object.get("branch_id"), "-")
            ),
            format!("Backup: {}", string_at(object.get("backup_id"), "-")),
            format!(
                "Owned VM: {} ({})  registered={}",
                string_at(object.get("backup_machine_name"), "-"),
                string_at(object.get("backup_machine_id"), "-"),
                object
                    .get("machine_registered")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
            ),
            format!(
                "Owned path: {}",
                string_at(object.get("destination_root"), "-")
            ),
            format!(
                "Estimated reclaim: {} bytes",
                object
                    .get("estimated_reclaimed_bytes")
                    .and_then(Value::as_u64)
                    .unwrap_or(0)
            ),
            format!(
                "BACKUP_REQUIRED binding present: {}",
                object
                    .get("backup_protection_present")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
            ),
            format!("Plan hash: {}", string_at(object.get("plan_hash"), "-")),
        ];
        for blocker in &blockers {
            lines.push(format!(
                "Blocked: {}",
                blocker.as_str().unwrap_or("unknown blocker")
            ));
        }
        if blockers.is_empty() {
            lines.push(format!(
                "Next: winbranch snapshot backup delete {} --confirm-plan {} --project {}",
                string_at(object.get("backup_id"), "<BACKUP_ID>"),
                string_at(object.get("plan_hash"), "<HASH>"),
                string_at(object.get("project"), "<PROJECT>")
            ));
        }
        lines.push(
            "This permanently removes only the exact WinBranch-owned backup VM and operation directory; audit tombstones remain."
                .to_owned(),
        );
        return Some(lines.join("\n"));
    }

    if object.contains_key("backup_id")
        && object.contains_key("snapshot_uuid")
        && object.contains_key("backup_protection_present")
        && object.contains_key("plan_hash")
        && !object.contains_key("receipt")
    {
        let present = object
            .get("backup_protection_present")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let mut lines = vec![
            "Snapshot backup unbind plan (no changes made)".to_owned(),
            format!(
                "Project / branch: {} / {}",
                string_at(object.get("project"), "-"),
                string_at(object.get("branch_id"), "-")
            ),
            format!("Backup: {}", string_at(object.get("backup_id"), "-")),
            format!("Snapshot: {}", string_at(object.get("snapshot_uuid"), "-")),
            format!("BACKUP_REQUIRED binding present: {present}"),
            format!(
                "Backup evidence: verified={}  restore-drilled={}",
                object
                    .get("backup_verified")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                object
                    .get("restore_drilled")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
            ),
            format!("Plan hash: {}", string_at(object.get("plan_hash"), "-")),
        ];
        append_snapshot_blockers(&mut lines, object.get("blockers"));
        if present {
            lines.push(format!(
                "Next: winbranch snapshot backup unbind {} --confirm-plan {} --project {}",
                string_at(object.get("backup_id"), "<BACKUP_ID>"),
                string_at(object.get("plan_hash"), "<HASH>"),
                string_at(object.get("project"), "<PROJECT>")
            ));
        } else {
            lines.push("No change is authorized: the exact backup binding is absent.".to_owned());
        }
        lines.push(
            "Only the exact BACKUP_REQUIRED:<backup-id> reason is removed; backup data and the snapshot are preserved."
                .to_owned(),
        );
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
            "Use snapshot unprotect for USER; use snapshot backup unbind for an exact BACKUP_REQUIRED:<backup-id> binding."
                .to_owned(),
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
    } else if string_at(receipt.get("subject_status"), "") == "BACKUP_DELETED" {
        "backup delete"
    } else if object.get("removed_reason").and_then(Value::as_str) == Some("BACKUP_REQUIRED") {
        "backup unbind"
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
    if let Some(backup_id) = object.get("backup_id").and_then(Value::as_str) {
        lines.push(format!("Backup binding: {backup_id}"));
    } else if let Some(backup_id) = object
        .get("backup")
        .and_then(|backup| backup.get("backup_id"))
        .and_then(Value::as_str)
    {
        lines.push(format!("Backup: {backup_id}"));
    }
    if let Some(reclaimed_bytes) = object.get("reclaimed_bytes").and_then(Value::as_u64) {
        lines.push(format!("Reclaimed backup payload: {reclaimed_bytes} bytes"));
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
        lines.push(format!(
            "Target cursor: {} -> {}  changed={}",
            string_at(object.get("cursor_before"), "-"),
            string_at(object.get("cursor_after"), "-"),
            object
                .get("cursor_changed")
                .and_then(Value::as_bool)
                .unwrap_or(false)
        ));
        lines.push(format!(
            "Mandatory verification: {}",
            string_at(
                object.get("mandatory_verification"),
                "winbranch snapshot verify --branch <TARGET> --start-and-return"
            )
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
                "{} backup VM: {}",
                if operation == "backup delete" {
                    "Deleted"
                } else {
                    "Preserved cold"
                },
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

fn artifact_human_summary(object: &serde_json::Map<String, Value>) -> Option<String> {
    if object.contains_key("manifest_schema_version")
        && object.contains_key("artifacts")
        && object.contains_key("instances")
    {
        let artifacts = object.get("artifacts")?.as_array()?;
        let instances = object.get("instances")?.as_array()?;
        let mut lines = vec![
            "Artifact catalog".to_owned(),
            format!(
                "Project / branch: {} / {}",
                string_at(object.get("project"), "-"),
                string_at(object.get("branch_id"), "-")
            ),
            format!(
                "Instances: {}  artifacts: {}  legacy-unscoped: {}",
                instances.len(),
                artifacts.len(),
                object
                    .get("legacy_unscoped_count")
                    .and_then(Value::as_u64)
                    .unwrap_or(0)
            ),
        ];
        for entry in artifacts {
            let record = entry.get("record").and_then(Value::as_object)?;
            lines.push(format!(
                "  {}  instance={}  path={}  present={}  legacy={}",
                string_at(record.get("artifact_id"), "?"),
                short_id(string_at(record.get("branch_instance_id"), "legacy")),
                string_at(record.get("relative_path"), "?"),
                entry
                    .get("file_present")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                record
                    .get("legacy_unscoped")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            ));
        }
        lines.push(
            "Use artifact verify/export with an artifact ID; --json includes complete provenance."
                .to_owned(),
        );
        return Some(lines.join("\n"));
    }

    if object.contains_key("artifact")
        && object.contains_key("verified")
        && object.contains_key("hash_matches")
    {
        let artifact = object.get("artifact")?.as_object()?;
        return Some(
            [
                "Artifact verification".to_owned(),
                format!("Artifact: {}", string_at(artifact.get("artifact_id"), "?")),
                format!("Path: {}", string_at(object.get("path"), "?")),
                format!(
                    "Present / size / hash: {} / {} / {}",
                    bool_at(object.get("present")),
                    bool_at(object.get("size_matches")),
                    bool_at(object.get("hash_matches")),
                ),
                format!("Verified: {}", bool_at(object.get("verified"))),
            ]
            .join("\n"),
        );
    }

    if object.contains_key("artifact")
        && object.contains_key("export_root")
        && object.contains_key("manifest_path")
    {
        let artifact = object.get("artifact")?.as_object()?;
        return Some(
            [
                "Artifact export result".to_owned(),
                format!("Artifact: {}", string_at(artifact.get("artifact_id"), "?")),
                format!("Exported: {}", string_at(object.get("exported_path"), "?")),
                format!("Manifest: {}", string_at(object.get("manifest_path"), "?")),
                "Source artifact and immutable catalog row were preserved.".to_owned(),
            ]
            .join("\n"),
        );
    }

    if object.contains_key("candidates")
        && object.contains_key("indexed_artifacts_preserved")
        && object.contains_key("plan_hash")
    {
        let candidates = object.get("candidates")?.as_array()?;
        return Some(
            [
                "Artifact prune plan".to_owned(),
                format!(
                    "Project / branch: {} / {}",
                    string_at(object.get("project"), "-"),
                    string_at(object.get("branch_id"), "-")
                ),
                format!(
                    "Stale unindexed partials: {}  indexed artifacts preserved: {}",
                    candidates.len(),
                    object
                        .get("indexed_artifacts_preserved")
                        .and_then(Value::as_u64)
                        .unwrap_or(0)
                ),
                format!("Plan hash: {}", string_at(object.get("plan_hash"), "?")),
                format!(
                    "Next: winbranch artifact prune --branch {} --confirm-plan {} --project {}",
                    string_at(object.get("branch_id"), "<BRANCH>"),
                    string_at(object.get("plan_hash"), "<HASH>"),
                    string_at(object.get("project"), "<PROJECT>")
                ),
            ]
            .join("\n"),
        );
    }

    if let Some(plan) = object.get("plan").and_then(Value::as_object)
        && object.contains_key("removed_files")
        && object.contains_key("reclaimed_bytes")
    {
        return Some(
            [
                "Artifact prune result".to_owned(),
                format!(
                    "Project / branch: {} / {}",
                    string_at(plan.get("project"), "-"),
                    string_at(plan.get("branch_id"), "-")
                ),
                format!(
                    "Removed partials: {}  reclaimed bytes: {}",
                    object
                        .get("removed_files")
                        .and_then(Value::as_array)
                        .map_or(0, Vec::len),
                    object
                        .get("reclaimed_bytes")
                        .and_then(Value::as_u64)
                        .unwrap_or(0)
                ),
                "Indexed artifacts and immutable catalog rows preserved: yes".to_owned(),
            ]
            .join("\n"),
        );
    }

    if object.contains_key("instances")
        && object
            .get("instances")
            .and_then(Value::as_array)
            .is_some_and(|instances| {
                instances
                    .first()
                    .is_none_or(|instance| instance.get("audit").is_some())
            })
        && object.contains_key("branch_id")
    {
        let instances = object.get("instances")?.as_array()?;
        let mut lines = vec![
            "Branch instance history".to_owned(),
            format!(
                "Project / branch display ID: {} / {}",
                string_at(object.get("project"), "-"),
                string_at(object.get("branch_id"), "-")
            ),
        ];
        for history in instances {
            let instance = history.get("instance").and_then(Value::as_object)?;
            let audit = history.get("audit").and_then(Value::as_object)?;
            lines.push(format!(
                "  {}  status={}  VM={}  snapshots={} materializations={} artifacts={} created={} destroyed={}",
                string_at(instance.get("branch_instance_id"), "?"),
                string_at(instance.get("status"), "?"),
                string_at(instance.get("vm_uuid"), "-"),
                audit.get("snapshot_record_count").and_then(Value::as_u64).unwrap_or(0),
                audit.get("materialization_count").and_then(Value::as_u64).unwrap_or(0),
                audit.get("artifact_count").and_then(Value::as_u64).unwrap_or(0),
                string_at(instance.get("created_at"), "?"),
                string_at(instance.get("destroyed_at"), "-"),
            ));
        }
        lines.push(
            "Use --json for snapshots, materializations, recipe hashes and artifact provenance."
                .to_owned(),
        );
        return Some(lines.join("\n"));
    }
    None
}

fn bool_at(value: Option<&Value>) -> &'static str {
    value
        .and_then(Value::as_bool)
        .map_or("unknown", |value| if value { "yes" } else { "NO" })
}

fn payload_human_summary(object: &serde_json::Map<String, Value>) -> Option<String> {
    if let (Some(plan), Some(run)) = (
        object.get("plan").and_then(Value::as_object),
        object.get("run").and_then(Value::as_object),
    ) {
        return Some(
            [
                "Payload run result".to_owned(),
                format!("Payload: {}", string_at(plan.get("payload_id"), "?")),
                format!("Run: {}", string_at(run.get("run_id"), "?")),
                format!("Status: {}", string_at(run.get("status"), "?")),
                format!(
                    "Termination: {}",
                    string_at(run.get("termination_kind"), "?")
                ),
                format!(
                    "Exit code: {}",
                    run.get("exit_code")
                        .map_or_else(|| "-".to_owned(), compact_value)
                ),
                format!(
                    "Profile: {} / identity {}",
                    string_at(plan.get("execution_profile"), "?"),
                    string_at(plan.get("execution_identity"), "?")
                ),
                format!(
                    "Stdout artifact: {}",
                    object
                        .get("stdout_artifact")
                        .and_then(|value| value.get("relative_path"))
                        .and_then(Value::as_str)
                        .unwrap_or("-")
                ),
                format!(
                    "Stderr artifact: {}",
                    object
                        .get("stderr_artifact")
                        .and_then(|value| value.get("relative_path"))
                        .and_then(Value::as_str)
                        .unwrap_or("-")
                ),
                "Use --json for raw artifact metadata, exit-code hex, transport evidence and receipt."
                    .to_owned(),
            ]
            .join("\n"),
        );
    }
    if let Some(run) = object.get("run").and_then(Value::as_object)
        && object.contains_key("source_operation")
    {
        return Some(
            [
                "Payload run record (stored state; VM not contacted)".to_owned(),
                format!("Run: {}", string_at(run.get("run_id"), "?")),
                format!("Payload: {}", string_at(run.get("payload_id"), "?")),
                format!("Status: {}", string_at(run.get("status"), "?")),
                format!(
                    "Termination / exit: {} / {}",
                    string_at(run.get("termination_kind"), "-"),
                    run.get("exit_code")
                        .map_or_else(|| "-".to_owned(), compact_value)
                ),
                format!(
                    "Profile / process: {} / {}",
                    string_at(run.get("execution_profile"), "?"),
                    run.get("process_id")
                        .map_or_else(|| "-".to_owned(), compact_value)
                ),
                format!(
                    "Source operation: {}",
                    string_at(run.get("created_operation_id"), "?")
                ),
                "Use --json for the captured run plan, result hashes/previews, source operation, and receipt."
                    .to_owned(),
            ]
            .join("\n"),
        );
    }
    if let Some(runs) = object.get("runs").and_then(Value::as_array)
        && object.contains_key("payload_id")
    {
        let mut lines = vec![
            "Payload runs (stored state; VM not contacted)".to_owned(),
            format!("Payload: {}", string_at(object.get("payload_id"), "?")),
            format!("Runs: {}", runs.len()),
        ];
        for run in runs.iter().filter_map(Value::as_object) {
            lines.push(format!(
                "  {}  status={} termination={} exit={} started={}",
                string_at(run.get("run_id"), "?"),
                string_at(run.get("status"), "?"),
                string_at(run.get("termination_kind"), "-"),
                run.get("exit_code")
                    .map_or_else(|| "-".to_owned(), compact_value),
                string_at(run.get("started_at"), "?"),
            ));
        }
        return Some(lines.join("\n"));
    }
    if object.contains_key("plan_hash")
        && object.contains_key("run_id")
        && object.contains_key("resolution")
    {
        let mut lines = vec![
            "Payload run recovery plan (no payload re-execution)".to_owned(),
            format!("Run: {}", string_at(object.get("run_id"), "?")),
            format!("Resolution: {}", string_at(object.get("resolution"), "?")),
            format!(
                "VM state: {}",
                object
                    .get("machine_state")
                    .and_then(|value| value.get("machine"))
                    .and_then(|value| value.get("state"))
                    .and_then(Value::as_str)
                    .unwrap_or("?")
            ),
        ];
        if let Some(blockers) = object.get("blockers").and_then(Value::as_array) {
            lines.push(format!("Blockers: {}", blockers.len()));
            for blocker in blockers.iter().filter_map(Value::as_str) {
                lines.push(format!("  BLOCKED: {blocker}"));
            }
        }
        lines.push(format!(
            "Confirm plan: {}",
            string_at(object.get("plan_hash"), "?")
        ));
        return Some(lines.join("\n"));
    }
    if object.contains_key("plan_hash")
        && object.contains_key("payload_id")
        && object.contains_key("expected_manifest_sha256")
    {
        let mut lines = vec![
            "Payload delete plan".to_owned(),
            format!("Payload: {}", string_at(object.get("payload_id"), "?")),
            format!(
                "Guest root: {}",
                string_at(object.get("expected_guest_root"), "?")
            ),
            format!(
                "Guest payload present: {}",
                bool_at(object.get("live_payload_present"))
            ),
            format!(
                "Manifest: expected={} live={}",
                string_at(object.get("expected_manifest_sha256"), "?"),
                string_at(object.get("live_manifest_sha256"), "-")
            ),
        ];
        if let Some(blockers) = object.get("blockers").and_then(Value::as_array) {
            lines.push(format!("Blockers: {}", blockers.len()));
            for blocker in blockers.iter().filter_map(Value::as_str) {
                lines.push(format!("  BLOCKED: {blocker}"));
            }
        }
        lines.push(format!(
            "Confirm plan: {}",
            string_at(object.get("plan_hash"), "?")
        ));
        return Some(lines.join("\n"));
    }
    if let (Some(plan), Some(payload)) = (
        object.get("plan").and_then(Value::as_object),
        object.get("payload").and_then(Value::as_object),
    ) && object.contains_key("guest_result")
    {
        return Some(
            [
                "Payload guest content deleted".to_owned(),
                format!("Payload: {}", string_at(payload.get("payload_id"), "?")),
                format!("Status: {}", string_at(payload.get("status"), "?")),
                format!(
                    "Guest root: {}",
                    string_at(plan.get("expected_guest_root"), "?")
                ),
                "SQLite payload/run/receipt history was retained.".to_owned(),
            ]
            .join("\n"),
        );
    }
    if let Some(payload) = object.get("payload").and_then(Value::as_object)
        && object.contains_key("transfer")
    {
        return Some(
            [
                "Payload staged".to_owned(),
                format!("Payload: {}", string_at(payload.get("payload_id"), "?")),
                format!("Project: {}", string_at(payload.get("project_id"), "?")),
                format!("Branch: {}", string_at(payload.get("branch_id"), "?")),
                format!(
                    "Materialization: {}",
                    string_at(payload.get("materialization_id"), "?")
                ),
                format!(
                    "Entry: {}",
                    string_at(payload.get("entry_guest_path"), "?")
                ),
                format!(
                    "Manifest SHA-256: {}",
                    string_at(payload.get("manifest_sha256"), "?")
                ),
                format!(
                    "Files / bytes: {} / {}",
                    payload.get("file_count").map_or_else(
                        || "?".to_owned(),
                        compact_value
                    ),
                    payload.get("total_size_bytes").map_or_else(
                        || "?".to_owned(),
                        compact_value
                    )
                ),
                "Next: run `payload run <payload-id> --execution-profile <profile> --dry-run` with the same exact target."
                    .to_owned(),
            ]
            .join("\n"),
        );
    }
    if object.contains_key("plan_hash")
        && object.contains_key("payload_id")
        && object.contains_key("execution_profile")
    {
        let mut lines = vec![
            "Payload run plan (no execution)".to_owned(),
            format!("Payload: {}", string_at(object.get("payload_id"), "?")),
            format!(
                "Target: {}/{} instance={} materialization={}",
                string_at(object.get("project"), "?"),
                string_at(object.get("branch_id"), "?"),
                string_at(object.get("branch_instance_id"), "?"),
                string_at(object.get("materialization_id"), "?")
            ),
            format!(
                "Profile: {} / identity {}",
                string_at(object.get("execution_profile"), "?"),
                string_at(object.get("execution_identity"), "?")
            ),
            format!(
                "Timeout / argv: {} seconds / {} item(s)",
                object
                    .get("timeout_seconds")
                    .map_or_else(|| "?".to_owned(), compact_value),
                object
                    .get("argv")
                    .and_then(Value::as_array)
                    .map_or(0, Vec::len)
            ),
        ];
        if let Some(blockers) = object.get("blockers").and_then(Value::as_array) {
            lines.push(format!("Blockers: {}", blockers.len()));
            for blocker in blockers.iter().filter_map(Value::as_str) {
                lines.push(format!("  BLOCKED: {blocker}"));
            }
        }
        if let Some(risks) = object.get("risks").and_then(Value::as_array) {
            for risk in risks.iter().filter_map(Value::as_str) {
                lines.push(format!("Risk: {risk}"));
            }
        }
        lines.push(format!(
            "Confirm plan: {}",
            string_at(object.get("plan_hash"), "?")
        ));
        return Some(lines.join("\n"));
    }
    if object.contains_key("payload_id")
        && object.contains_key("manifest_sha256")
        && object.contains_key("entry_guest_path")
    {
        return Some(
            [
                "Payload record".to_owned(),
                format!("Payload: {}", string_at(object.get("payload_id"), "?")),
                format!("Status: {}", string_at(object.get("status"), "?")),
                format!(
                    "Materialization: {}",
                    string_at(object.get("materialization_id"), "?")
                ),
                format!("Entry: {}", string_at(object.get("entry_guest_path"), "?")),
                format!(
                    "Manifest SHA-256: {}",
                    string_at(object.get("manifest_sha256"), "?")
                ),
            ]
            .join("\n"),
        );
    }
    if object.contains_key("payloads")
        && object.contains_key("current_materialization_id")
        && object.contains_key("branch_instance_id")
    {
        let payloads = object.get("payloads").and_then(Value::as_array)?;
        let mut lines = vec![
            "Payload catalog (stored state; VM not contacted)".to_owned(),
            format!("Project: {}", string_at(object.get("project"), "?")),
            format!("Branch: {}", string_at(object.get("branch_id"), "?")),
            format!(
                "Current materialization: {}",
                string_at(object.get("current_materialization_id"), "?")
            ),
            format!("Payloads: {}", payloads.len()),
        ];
        for payload in payloads.iter().filter_map(Value::as_object) {
            lines.push(format!(
                "  {}  {}  materialization={}  entry={}",
                string_at(payload.get("payload_id"), "?"),
                string_at(payload.get("status"), "?"),
                string_at(payload.get("materialization_id"), "?"),
                string_at(payload.get("entry_relative_path"), "?")
            ));
        }
        return Some(lines.join("\n"));
    }
    None
}

fn human_summary(value: &serde_json::Value) -> Option<String> {
    let object = value.as_object()?;
    if let Some(summary) = payload_human_summary(object) {
        return Some(summary);
    }
    if object.contains_key("manual_host_command")
        && object.contains_key("host_debugger_management")
        && object.contains_key("named_pipe")
    {
        let mut lines = vec![
            "External kernel-debugger connection (WinBranch does not launch it)".to_owned(),
            format!("Project: {}", string_at(object.get("project"), "-")),
            format!("Branch: {}", string_at(object.get("branch_id"), "-")),
            format!(
                "Named pipe: {}",
                string_at(object.get("named_pipe"), "not configured")
            ),
            format!(
                "Ready to connect: {} (stored configuration; verify the live connection in KD/WinDbg)",
                bool_at(object.get("ready_to_connect"))
            ),
        ];
        if let Some(command) = object.get("manual_host_command").and_then(Value::as_str) {
            lines.push(format!("WinDbg: {command}"));
        }
        if let Some(command) = object.get("manual_kd_command").and_then(Value::as_str) {
            lines.push(format!("KD: {command}"));
        }
        if let Some(actions) = object.get("next_actions").and_then(Value::as_array) {
            for action in actions.iter().filter_map(Value::as_str) {
                lines.push(format!("Next: {action}"));
            }
        }
        if let Some(password) = object.get("guest_password").and_then(Value::as_str) {
            lines.push(format!(
                "Guest administrator password (sensitive): {password}"
            ));
        }
        lines.push(format!(
            "Responsibility: {}",
            string_at(
                object.get("host_debugger_management"),
                "EXTERNAL_USER_MANAGED"
            )
        ));
        lines.push(format!(
            "Warning: {}",
            string_at(object.get("warning"), "verify the connection in KD/WinDbg")
        ));
        return Some(lines.join("\n"));
    }
    if object.contains_key("credential_id")
        && object.contains_key("secret_revealed")
        && object.contains_key("scope")
    {
        return Some(
            [
                "Credential status".to_owned(),
                format!(
                    "Credential: {}",
                    string_at(object.get("credential_id"), "?")
                ),
                format!("Present: {}", bool_at(object.get("present"))),
                format!("Username: {}", string_at(object.get("username"), "-")),
                format!("Scope: {}", string_at(object.get("scope"), "global")),
                "Secret revealed: NO".to_owned(),
            ]
            .join("\n"),
        );
    }
    if object.contains_key("credential_id")
        && object.contains_key("password")
        && object.contains_key("warning")
    {
        return Some(
            [
                "Credential reveal (sensitive output)".to_owned(),
                format!(
                    "Credential: {}",
                    string_at(object.get("credential_id"), "?")
                ),
                format!("Username: {}", string_at(object.get("username"), "-")),
                format!("Password: {}", string_at(object.get("password"), "?")),
                format!(
                    "Warning: {}",
                    string_at(object.get("warning"), "protect this output")
                ),
            ]
            .join("\n"),
        );
    }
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

    if let Some(summary) = artifact_human_summary(object) {
        return Some(summary);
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
        assert!(enforce_payload_explicit_intent(&stage).is_ok());
        assert!(command_uses_virtualbox(&stage.command));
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
        assert!(enforce_payload_explicit_intent(&implicit).is_err());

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
        assert!(!command_uses_virtualbox(&plan.command));
        assert!(enforce_payload_explicit_intent(&plan).is_ok());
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
        assert!(command_uses_virtualbox(&recovery.command));
        assert!(enforce_payload_explicit_intent(&recovery).is_ok());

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
        assert!(command_uses_virtualbox(&snapshot_payload.command));
        assert!(enforce_payload_explicit_intent(&snapshot_payload).is_ok());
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
        let error = configure_target_selection(&missing, &store, Some("lab")).unwrap_err();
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
        configure_target_selection(&explicit, &store, Some("lab")).unwrap();
        let target = TARGET_SELECTION.lock().unwrap().clone().unwrap();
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
            assert!(!command_uses_virtualbox(&parsed.command));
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
    fn jsonl_progress_redacts_secret_values_but_preserves_safe_hashes_and_ids() {
        let redacted = redact_progress_value(json!({
            "password":"canary-password",
            "nested":{"guest_secret":"canary-secret","credential_id":"guest-admin"},
            "token":"canary-token",
            "token_sha256":"abc123",
        }));
        let serialized = serde_json::to_string(&redacted).unwrap();
        assert!(!serialized.contains("canary-password"));
        assert!(!serialized.contains("canary-secret"));
        assert!(!serialized.contains("canary-token"));
        assert_eq!(redacted["password"], "[REDACTED]");
        assert_eq!(redacted["nested"]["credential_id"], "guest-admin");
        assert_eq!(redacted["token_sha256"], "abc123");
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
