use serde::Serialize;
use std::path::PathBuf;
use winbranch_hypervisor::BranchCloneMode;
use winbranch_orchestrator::PayloadExecutionProfile;

#[derive(Debug)]
#[cfg_attr(feature = "cli", derive(clap::Subcommand))]
pub enum Command {
    /// Diagnose workspace, state, VirtualBox, tool paths and active locks without fixing anything.
    Doctor,
    /// List and select the workspace project cursor used only by interactive convenience mode.
    Project {
        #[cfg_attr(feature = "cli", command(subcommand))]
        command: ProjectCommand,
    },
    /// Show the current Windows token and WinBranch privilege boundaries.
    Privilege {
        #[cfg_attr(feature = "cli", command(subcommand))]
        command: PrivilegeCommand,
    },
    /// Manage the global guest-administrator credential; reveal is always explicit.
    Credential {
        #[cfg_attr(feature = "cli", command(subcommand))]
        command: CredentialCommand,
    },
    /// Register, discover, and inspect host Windows installation media.
    Iso {
        #[cfg_attr(feature = "cli", command(subcommand))]
        command: IsoCommand,
    },
    /// Create, resume, inspect, or destroy sealed base VMs from a recipe.
    Base {
        #[cfg_attr(feature = "cli", command(subcommand))]
        command: BaseCommand,
    },
    /// Inspect persistent host operations and their resource ownership.
    Operation {
        #[cfg_attr(feature = "cli", command(subcommand))]
        command: OperationCommand,
    },
    /// Inspect and resolve persisted Microsoft Catalog candidate decisions.
    Kb {
        #[cfg_attr(feature = "cli", command(subcommand))]
        command: KbCommand,
    },
    /// Create and operate branch VMs, or inspect their immutable instance history.
    Branch {
        #[cfg_attr(feature = "cli", command(subcommand))]
        command: BranchCommand,
    },
    /// Explore, verify, export, and safely prune immutable artifact evidence.
    Artifact {
        #[cfg_attr(feature = "cli", command(subcommand))]
        command: ArtifactCommand,
    },
    /// Manage the cold snapshot tree of a branch VM.
    Snapshot {
        #[cfg_attr(feature = "cli", command(subcommand))]
        command: SnapshotCommand,
    },
    /// Inspect or explicitly control the allowlisted guest agent transport.
    Agent {
        #[cfg_attr(feature = "cli", command(subcommand))]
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
        #[cfg_attr(feature = "cli", arg(long))]
        branch: Option<String>,
    },
    /// Configure guest kernel debugging and print external KD/WinDbg connection guidance.
    Debug {
        #[cfg_attr(feature = "cli", command(subcommand))]
        command: DebugCommand,
    },
    /// Inventory or collect signed driver evidence from a VERIFIED branch.
    Driver {
        #[cfg_attr(feature = "cli", command(subcommand))]
        command: DriverCommand,
    },
    /// Transfer files through the bounded branch exchange root.
    File {
        #[cfg_attr(feature = "cli", command(subcommand))]
        command: FileCommand,
    },
    /// Stage and explicitly execute hash-bound host payloads inside one branch materialization.
    Payload {
        #[cfg_attr(feature = "cli", command(subcommand))]
        command: PayloadCommand,
    },
    /// Collect the allowlisted system artifact profile into immutable provenance storage.
    Collect {
        /// Branch display ID; defaults to the interactive project cursor.
        #[cfg_attr(feature = "cli", arg(long))]
        branch: Option<String>,
    },
    /// Compatibility alias for `branch destroy`.
    Destroy {
        /// Existing branch display ID; cursor fallback is intentionally disabled.
        branch_id: String,
        /// Hidden compatibility acknowledgement; canonical flows use a fresh plan hash.
        #[cfg_attr(feature = "cli", arg(long, conflicts_with_all = ["dry_run", "confirm_plan"]))]
        confirm: bool,
        /// Print the complete destroy plan without creating an operation.
        #[cfg_attr(feature = "cli", arg(long, conflicts_with_all = ["confirm", "confirm_plan"]))]
        dry_run: bool,
        /// Execute only if the complete fresh destroy plan still matches this hash.
        #[cfg_attr(feature = "cli", arg(long, value_name = "HASH", conflicts_with_all = ["confirm", "dry_run"]))]
        confirm_plan: Option<String>,
    },
}

#[derive(Debug)]
#[cfg_attr(feature = "cli", derive(clap::Subcommand))]
pub enum ProjectCommand {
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

#[derive(Debug)]
#[cfg_attr(feature = "cli", derive(clap::Subcommand))]
pub enum PrivilegeCommand {
    /// Inspect the current Windows identity, integrity level, and allowed process boundaries.
    Status,
}

#[derive(Debug)]
#[cfg_attr(feature = "cli", derive(clap::Subcommand))]
pub enum CredentialCommand {
    /// Store or replace the global guest-administrator credential after an interactive prompt.
    Set {
        /// Global credential identifier referenced by base recipes.
        credential_id: String,
        /// Optional guest username stored with the secret.
        #[cfg_attr(feature = "cli", arg(long))]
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
        #[cfg_attr(feature = "cli", arg(long))]
        allow_redirect: bool,
    },
    /// Compatibility alias for `credential reveal`; scheduled for removal after the documented transition.
    #[cfg_attr(feature = "cli", command(hide = true))]
    Show {
        credential_id: String,
        #[cfg_attr(feature = "cli", arg(long))]
        allow_redirect: bool,
    },
}

#[derive(Debug)]
#[cfg_attr(feature = "cli", derive(clap::Subcommand))]
pub enum IsoCommand {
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

#[derive(Debug)]
#[cfg_attr(feature = "cli", derive(clap::Subcommand))]
pub enum BaseCommand {
    /// Create and seal a base VM; interrupted work must use `base resume`.
    Create {
        /// Base recipe YAML path.
        #[cfg_attr(feature = "cli", arg(long))]
        spec: PathBuf,
    },
    /// Resume a persisted incomplete base operation without creating a duplicate VM.
    Resume {
        /// Existing base identifier.
        base_id: String,
        /// Optional compatible recipe path; otherwise the persisted recipe is used.
        #[cfg_attr(feature = "cli", arg(long))]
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
        #[cfg_attr(feature = "cli", arg(long, conflicts_with_all = ["dry_run", "confirm_plan"]))]
        confirm: bool,
        /// Print VM state, dependencies, reclaimed bytes and a fingerprint-bound plan.
        #[cfg_attr(feature = "cli", arg(long, conflicts_with_all = ["confirm", "confirm_plan"]))]
        dry_run: bool,
        /// Execute only if the complete fresh plan still matches this hash.
        #[cfg_attr(feature = "cli", arg(long, value_name = "HASH", conflicts_with_all = ["confirm", "dry_run"]))]
        confirm_plan: Option<String>,
    },
}

#[derive(Debug)]
#[cfg_attr(feature = "cli", derive(clap::Subcommand))]
pub enum OperationCommand {
    /// List persisted operations for the selected project.
    List {
        /// Optional branch filter; omission lists every operation in the project.
        #[cfg_attr(feature = "cli", arg(long))]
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
        #[cfg_attr(feature = "cli", arg(long, default_value_t = 1000, value_parser = clap::value_parser!(u64).range(100..)))]
        interval_ms: u64,
        /// Optional maximum wait duration; omission waits until terminal.
        #[cfg_attr(feature = "cli", arg(long))]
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
        #[cfg_attr(feature = "cli", arg(long, default_value_t = 30, value_parser = clap::value_parser!(u64).range(15..)))]
        stale_after_seconds: u64,
    },
    /// Resume base/branch creation or recover a snapshot operation from journal and live evidence.
    Resume {
        /// Failed or interrupted source operation whose durable evidence is reused.
        operation_id: String,
    },
}

#[derive(Debug)]
#[cfg_attr(feature = "cli", derive(clap::Subcommand))]
pub enum KbCommand {
    /// Show the stored candidate set, compatibility diagnostics, and decision fingerprint.
    Candidates {
        /// Branch display ID; defaults to the interactive project cursor.
        #[cfg_attr(feature = "cli", arg(long))]
        branch: Option<String>,
    },
    /// Show the same persisted KB decision state as `kb candidates`.
    Status {
        /// Branch display ID; defaults to the interactive project cursor.
        #[cfg_attr(feature = "cli", arg(long))]
        branch: Option<String>,
    },
    /// Approve one persisted GUID for this fingerprint; `branch resume` may install it.
    Select {
        /// Branch display ID; defaults to the interactive project cursor.
        #[cfg_attr(feature = "cli", arg(long))]
        branch: Option<String>,
        /// Exact GUID from the persisted candidate set; this is an explicit operator override.
        #[cfg_attr(feature = "cli", arg(long))]
        guid: String,
    },
    /// Reject one GUID for this fingerprint; `branch resume` re-evaluates the remainder.
    Reject {
        /// Branch display ID; defaults to the interactive project cursor.
        #[cfg_attr(feature = "cli", arg(long))]
        branch: Option<String>,
        /// Exact GUID from the persisted candidate set.
        #[cfg_attr(feature = "cli", arg(long))]
        guid: String,
        /// Durable operator explanation for rejecting this candidate fingerprint.
        #[cfg_attr(feature = "cli", arg(long))]
        reason: String,
    },
}

#[derive(Debug)]
#[cfg_attr(feature = "cli", derive(clap::Subcommand))]
pub enum BranchCommand {
    /// Create a new branch. Existing incomplete branches must use `branch resume`.
    Create {
        /// Sealed base identifier used as the clone source.
        #[cfg_attr(feature = "cli", arg(long))]
        base: String,
        /// Optional KB number; omit for the control branch.
        #[cfg_attr(feature = "cli", arg(long))]
        kb: Option<String>,
        /// Optional branch display ID; otherwise a deterministic name is derived.
        #[cfg_attr(feature = "cli", arg(long))]
        name: Option<String>,
    },
    /// Clone an immutable point from an existing branch into a new branch.
    Clone {
        /// Existing source branch display ID; never inferred from the target name.
        #[cfg_attr(feature = "cli", arg(long))]
        source_branch: String,
        /// Managed immutable snapshot name, UUID, or unique UUID prefix.
        #[cfg_attr(feature = "cli", arg(long, conflicts_with = "source_working"))]
        source_snapshot: Option<String>,
        /// Capture the current working state as a protected checkpoint before cloning.
        #[cfg_attr(
            feature = "cli",
            arg(long, conflicts_with = "source_snapshot", requires = "checkpoint")
        )]
        source_working: bool,
        /// Visible checkpoint name required by --source-working.
        #[cfg_attr(feature = "cli", arg(long, requires = "source_working"))]
        checkpoint: Option<String>,
        /// New target branch display ID.
        #[cfg_attr(feature = "cli", arg(long))]
        name: String,
        /// Linked preserves a source dependency; full requires independent disk capacity.
        #[cfg_attr(feature = "cli", arg(long, value_enum, default_value_t = BranchCloneModeArg::Linked))]
        mode: BranchCloneModeArg,
        /// Stop a running source before the cold-only clone preflight.
        #[cfg_attr(feature = "cli", arg(long))]
        stop: bool,
        /// Keep the current project cursor instead of selecting the new PENDING target.
        #[cfg_attr(feature = "cli", arg(long))]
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
        #[cfg_attr(feature = "cli", arg(long, value_enum))]
        policy: BranchAbandonPolicyArg,
        /// Operator reason stored in immutable operation evidence.
        #[cfg_attr(feature = "cli", arg(long))]
        reason: String,
        /// Print a side-effect-free, fingerprint-bound policy plan.
        #[cfg_attr(feature = "cli", arg(long, conflicts_with = "confirm_plan"))]
        dry_run: bool,
        /// Execute only when the fresh policy plan still matches this hash.
        #[cfg_attr(
            feature = "cli",
            arg(long, value_name = "HASH", conflicts_with = "dry_run")
        )]
        confirm_plan: Option<String>,
    },
    /// Request a normal shutdown, or an explicitly forced stop, without changing lifecycle intent.
    Stop {
        /// Branch display ID; defaults to the interactive project cursor.
        #[cfg_attr(feature = "cli", arg(long))]
        branch: Option<String>,
        /// Permit the documented forced-stop fallback when normal shutdown cannot complete.
        #[cfg_attr(feature = "cli", arg(long))]
        force: bool,
        /// Print the current VM state and force-stop consequences without stopping it.
        #[cfg_attr(
            feature = "cli",
            arg(long, requires = "force", conflicts_with = "confirm_plan")
        )]
        dry_run: bool,
        /// Force-stop only if the fresh VM-state-bound plan still matches this hash.
        #[cfg_attr(
            feature = "cli",
            arg(
                long,
                value_name = "HASH",
                requires = "force",
                conflicts_with = "dry_run"
            )
        )]
        confirm_plan: Option<String>,
    },
    /// Start a VERIFIED branch subject to the resolved host-memory reserve.
    Start {
        /// Branch display ID; defaults to the interactive project cursor.
        #[cfg_attr(feature = "cli", arg(long))]
        branch: Option<String>,
    },
    /// Show the branch guest Windows release/build/edition/architecture.
    /// Running VMs are queried live; stopped VMs use clearly marked stored data.
    Identity {
        /// Branch display ID; defaults to the interactive project cursor.
        #[cfg_attr(feature = "cli", arg(long))]
        branch: Option<String>,
    },
    /// Capture the branch display as an immutable artifact or an explicit host file.
    Screenshot {
        /// Branch display ID; defaults to the interactive project cursor.
        #[cfg_attr(feature = "cli", arg(long))]
        branch: Option<String>,
        /// Host destination; defaults to the immutable artifact namespace.
        #[cfg_attr(feature = "cli", arg(long))]
        output: Option<PathBuf>,
    },
    /// Run an allowlisted PowerShell profile through the verified guest path.
    Powershell {
        /// Host PowerShell script path.
        #[cfg_attr(feature = "cli", arg(long))]
        script: PathBuf,
        /// Branch display ID; defaults to the interactive project cursor.
        #[cfg_attr(feature = "cli", arg(long))]
        branch: Option<String>,
        /// Guest execution timeout; failure preserves operation evidence.
        #[cfg_attr(feature = "cli", arg(long, default_value_t = 900))]
        timeout_seconds: u64,
    },
    /// Delete one project-owned branch VM and its differencing media.
    Destroy {
        /// Existing branch display ID; cursor fallback is intentionally disabled.
        branch_id: String,
        /// Compatibility acknowledgement; prefer --dry-run followed by --confirm-plan HASH.
        #[cfg_attr(feature = "cli", arg(long, conflicts_with_all = ["dry_run", "confirm_plan"]))]
        confirm: bool,
        /// Print the complete machine-readable destroy plan without creating an operation.
        #[cfg_attr(feature = "cli", arg(long, conflicts_with_all = ["confirm", "confirm_plan"]))]
        dry_run: bool,
        /// Execute only if the complete destroy plan still has this hash.
        #[cfg_attr(feature = "cli", arg(long, value_name = "HASH", conflicts_with_all = ["confirm", "dry_run"]))]
        confirm_plan: Option<String>,
    },
    /// Show every immutable instance that has used a branch display ID.
    History {
        /// Branch display ID whose active and destroyed instances are listed.
        branch_id: String,
    },
}

#[derive(Debug)]
#[cfg_attr(feature = "cli", derive(clap::Subcommand))]
pub enum ArtifactCommand {
    /// List indexed artifacts across every active or destroyed instance of a branch ID.
    List {
        /// Branch display ID; cursor fallback is disabled by --explicit.
        #[cfg_attr(feature = "cli", arg(long))]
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
        #[cfg_attr(feature = "cli", arg(long))]
        destination: PathBuf,
    },
    /// Remove only unindexed `.partial` files older than one hour; indexed evidence is preserved.
    Prune {
        /// Branch display ID; cursor fallback is disabled by --explicit.
        #[cfg_attr(feature = "cli", arg(long))]
        branch: Option<String>,
        /// Produce a side-effect-free candidate list and fingerprint-bound plan hash.
        #[cfg_attr(feature = "cli", arg(long, conflicts_with = "confirm_plan"))]
        dry_run: bool,
        /// Execute only if the complete candidate set still matches this plan hash.
        #[cfg_attr(
            feature = "cli",
            arg(long, value_name = "HASH", conflicts_with = "dry_run")
        )]
        confirm_plan: Option<String>,
    },
}

#[derive(Debug, Clone, Copy, Serialize)]
#[cfg_attr(feature = "cli", derive(clap::ValueEnum))]
#[serde(rename_all = "lowercase")]
pub enum BranchCloneModeArg {
    Linked,
    Full,
}

#[derive(Debug, Clone, Copy, Serialize)]
#[cfg_attr(feature = "cli", derive(clap::ValueEnum))]
#[serde(rename_all = "lowercase")]
pub enum BranchAbandonPolicyArg {
    Keep,
    Archive,
    Delete,
}

impl BranchAbandonPolicyArg {
    pub fn as_str(self) -> &'static str {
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

#[derive(Debug)]
#[cfg_attr(feature = "cli", derive(clap::Subcommand))]
pub enum SnapshotCommand {
    /// List managed snapshots from SQLite, optionally comparing VirtualBox live state.
    List {
        /// Target branch; defaults to the current project cursor when unambiguous.
        #[cfg_attr(feature = "cli", arg(long))]
        branch: Option<String>,
        /// Probe VirtualBox twice and include live drift evidence; does not persist reconciliation.
        #[cfg_attr(feature = "cli", arg(long))]
        live: bool,
    },
    /// Render the managed snapshot tree and the separate working-state node.
    Tree {
        /// Target branch; defaults to the current project cursor when unambiguous.
        #[cfg_attr(feature = "cli", arg(long))]
        branch: Option<String>,
        /// Probe VirtualBox twice and include live drift evidence; does not persist reconciliation.
        #[cfg_attr(feature = "cli", arg(long))]
        live: bool,
    },
    /// Show the current materialization and working-state node.
    Current {
        /// Target branch; defaults to the current project cursor when unambiguous.
        #[cfg_attr(feature = "cli", arg(long))]
        branch: Option<String>,
        /// Probe VirtualBox twice and include live drift evidence; does not persist reconciliation.
        #[cfg_attr(feature = "cli", arg(long))]
        live: bool,
    },
    /// Show one managed snapshot resolved by exact name, UUID, or unique UUID prefix.
    Show {
        /// Exact snapshot name, UUID, or unique UUID prefix.
        reference: String,
        /// Target branch; defaults to the current project cursor when unambiguous.
        #[cfg_attr(feature = "cli", arg(long))]
        branch: Option<String>,
        /// Probe VirtualBox twice and include live context; does not persist reconciliation.
        #[cfg_attr(feature = "cli", arg(long))]
        live: bool,
    },
    /// Create a PoweredOff/non-Saved managed snapshot.
    Create {
        /// New branch-local snapshot name; names remain reserved after deletion.
        name: String,
        /// Target branch; defaults to the current project cursor when unambiguous.
        #[cfg_attr(feature = "cli", arg(long))]
        branch: Option<String>,
        /// User-facing description stored with the managed snapshot.
        #[cfg_attr(feature = "cli", arg(long))]
        description: Option<String>,
        /// Stop a running owned VM before taking the required cold snapshot.
        #[cfg_attr(feature = "cli", arg(long))]
        stop: bool,
    },
    /// Restore a managed snapshot; modified working state requires preserve or explicit discard.
    Checkout {
        /// Exact snapshot name, UUID, or unique UUID prefix to restore.
        reference: String,
        /// Target branch; defaults to the current project cursor when unambiguous.
        #[cfg_attr(feature = "cli", arg(long))]
        branch: Option<String>,
        /// Stop a running owned VM before execution; unavailable with --dry-run.
        #[cfg_attr(feature = "cli", arg(long))]
        stop: bool,
        /// Capture modified working state under this snapshot name before restoring.
        #[cfg_attr(
            feature = "cli",
            arg(long, value_name = "NAME", conflicts_with = "discard_working_state")
        )]
        preserve_current_as: Option<String>,
        /// Explicitly allow modified working state to be discarded with a matching plan hash.
        #[cfg_attr(feature = "cli", arg(long))]
        discard_working_state: bool,
        /// Print a fingerprint-bound checkout plan without stopping or restoring the VM.
        #[cfg_attr(feature = "cli", arg(long, conflicts_with_all = ["stop", "confirm_plan"]))]
        dry_run: bool,
        /// Fingerprint-bound hash returned by --dry-run or a precondition error.
        #[cfg_attr(
            feature = "cli",
            arg(long, value_name = "HASH", conflicts_with = "dry_run")
        )]
        confirm_plan: Option<String>,
    },
    /// Verify the current pending materialization and restore its captured stable lifecycle.
    Verify {
        /// Target branch; defaults to the current project cursor when unambiguous.
        #[cfg_attr(feature = "cli", arg(long))]
        branch: Option<String>,
        /// Boot, verify guest identity/policy/transports, then restore the captured stable power state.
        #[cfg_attr(feature = "cli", arg(long))]
        start_and_return: bool,
    },
    /// Compare stored and live state, persisting only an append-only observation and safe drift state.
    Reconcile {
        /// Target branch; defaults to the current project cursor when unambiguous.
        #[cfg_attr(feature = "cli", arg(long))]
        branch: Option<String>,
    },
    /// Plan or execute deletion of one managed non-current leaf.
    Delete {
        /// Exact snapshot name, UUID, or unique UUID prefix to delete.
        reference: String,
        /// Target branch; defaults to the current project cursor when unambiguous.
        #[cfg_attr(feature = "cli", arg(long))]
        branch: Option<String>,
        /// Print blockers and a fingerprint-bound plan without deleting anything.
        #[cfg_attr(feature = "cli", arg(long, conflicts_with = "confirm_plan"))]
        dry_run: bool,
        /// Fresh plan hash required to delete an available non-current leaf.
        #[cfg_attr(
            feature = "cli",
            arg(long, value_name = "HASH", conflicts_with = "dry_run")
        )]
        confirm_plan: Option<String>,
    },
    /// Add user and optional backup-required protection reasons.
    Protect {
        /// Exact snapshot name, UUID, or unique UUID prefix to protect.
        reference: String,
        /// Target branch; defaults to the current project cursor when unambiguous.
        #[cfg_attr(feature = "cli", arg(long))]
        branch: Option<String>,
        /// Also bind a verified, restore-drilled backup as BACKUP_REQUIRED protection.
        #[cfg_attr(feature = "cli", arg(long, value_name = "BACKUP_ID"))]
        require_backup: Option<String>,
    },
    /// Show protection reasons and active linked-clone dependencies for one snapshot.
    Protections {
        /// Exact snapshot name, UUID, or unique UUID prefix to inspect.
        reference: String,
        /// Target branch; defaults to the current project cursor when unambiguous.
        #[cfg_attr(feature = "cli", arg(long))]
        branch: Option<String>,
    },
    /// Remove only the unscoped USER protection after a fingerprint-bound confirmation.
    Unprotect {
        /// Exact snapshot name, UUID, or unique UUID prefix whose USER reason may be removed.
        reference: String,
        /// Target branch; defaults to the current project cursor when unambiguous.
        #[cfg_attr(feature = "cli", arg(long))]
        branch: Option<String>,
        /// Print the exact protection-removal plan without changing SQLite state.
        #[cfg_attr(feature = "cli", arg(long, conflicts_with = "confirm_plan"))]
        dry_run: bool,
        /// Fresh plan hash authorizing removal of only the unscoped USER reason.
        #[cfg_attr(
            feature = "cli",
            arg(long, value_name = "HASH", conflicts_with = "dry_run")
        )]
        confirm_plan: Option<String>,
    },
    /// Run a profile on a snapshot-derived ephemeral branch, commit results, revert, and destroy it.
    Test {
        /// Exact snapshot name, UUID, or unique UUID prefix used as the disposable test source.
        reference: String,
        /// Source branch; defaults to the current project cursor when unambiguous.
        #[cfg_attr(feature = "cli", arg(long))]
        branch: Option<String>,
        /// PowerShell test profile copied to and executed in the ephemeral branch.
        #[cfg_attr(feature = "cli", arg(long))]
        profile: PathBuf,
        /// Existing or creatable host directory for immutable test results.
        #[cfg_attr(feature = "cli", arg(long))]
        results: PathBuf,
    },
    /// Run one explicit hash-bound payload in a clean disposable snapshot clone.
    PayloadTest {
        /// Exact snapshot name, UUID, or unique UUID prefix used as the disposable test source.
        reference: String,
        /// Host regular file or directory staged only into the disposable branch.
        #[cfg_attr(feature = "cli", arg(long))]
        source: PathBuf,
        /// Display name and, for a single file, its exact staged filename.
        #[cfg_attr(feature = "cli", arg(long))]
        name: String,
        /// Executable path relative to a staged directory; required for directories.
        #[cfg_attr(feature = "cli", arg(long, value_name = "RELATIVE_PATH"))]
        entry: Option<String>,
        /// One literal argv element; repeat to preserve exact argument boundaries.
        #[cfg_attr(feature = "cli", arg(long = "arg", allow_hyphen_values = true))]
        argv: Vec<String>,
        /// Process timeout in the disposable guest.
        #[cfg_attr(feature = "cli", arg(long, default_value_t = 900, value_parser = clap::value_parser!(u64).range(1..=86400)))]
        timeout_seconds: u64,
        /// Explicit execution authority; restricted is unavailable until a restricted runner exists.
        #[cfg_attr(feature = "cli", arg(long, value_enum))]
        execution_profile: PayloadExecutionProfileArg,
        /// Existing or creatable absolute host directory for manifest and raw output evidence.
        #[cfg_attr(feature = "cli", arg(long))]
        results: PathBuf,
        /// Source branch; explicit mode requires this argument.
        #[cfg_attr(feature = "cli", arg(long))]
        branch: Option<String>,
    },
    /// Terminalize a quarantined test run after its ephemeral instance is verifiably destroyed.
    TestRecover {
        /// Quarantined snapshot test-run identifier to inspect and terminalize.
        test_run_id: String,
    },
    /// Create or verify a user-selected-path snapshot backup.
    Backup {
        #[cfg_attr(feature = "cli", command(subcommand))]
        command: SnapshotBackupCommand,
    },
}

#[derive(Debug)]
#[cfg_attr(feature = "cli", derive(clap::Subcommand))]
pub enum SnapshotBackupCommand {
    /// Export an immutable snapshot as a full copy under a user-selected storage root.
    Create {
        /// Exact snapshot name, UUID, or unique UUID prefix to copy.
        reference: String,
        /// Source branch; defaults to the current project cursor when unambiguous.
        #[cfg_attr(feature = "cli", arg(long))]
        branch: Option<String>,
        /// User-selected existing or creatable absolute backup root.
        #[cfg_attr(feature = "cli", arg(long))]
        destination: PathBuf,
    },
    /// Re-hash a backup and optionally boot its isolated restore copy.
    Verify {
        /// Backup identifier returned by snapshot backup create.
        backup_id: String,
        /// Boot an isolated disposable full-copy target, verify it, stop it, and remove it.
        #[cfg_attr(feature = "cli", arg(long))]
        restore_drill: bool,
    },
    /// Release one exact BACKUP_REQUIRED binding without deleting the backup or snapshot.
    Unbind {
        /// Backup identifier named by the BACKUP_REQUIRED protection.
        backup_id: String,
        /// Print the fingerprint-bound binding-removal plan without changing SQLite state.
        #[cfg_attr(feature = "cli", arg(long, conflicts_with = "confirm_plan"))]
        dry_run: bool,
        /// Fresh plan hash authorizing removal of only BACKUP_REQUIRED:<BACKUP_ID>.
        #[cfg_attr(
            feature = "cli",
            arg(long, value_name = "HASH", conflicts_with = "dry_run")
        )]
        confirm_plan: Option<String>,
    },
    /// Permanently remove one unbound backup VM and its owned payload directory.
    Delete {
        /// Backup identifier returned by snapshot backup create.
        backup_id: String,
        /// Print the identity-, ownership-, state-, and path-bound deletion plan.
        #[cfg_attr(feature = "cli", arg(long, conflicts_with = "confirm_plan"))]
        dry_run: bool,
        /// Fresh plan hash authorizing deletion of exactly this owned backup.
        #[cfg_attr(
            feature = "cli",
            arg(long, value_name = "HASH", conflicts_with = "dry_run")
        )]
        confirm_plan: Option<String>,
    },
}

#[derive(Debug)]
#[cfg_attr(feature = "cli", derive(clap::Subcommand))]
pub enum DebugCommand {
    /// Inspect stored gates and print the exact guest/external-debugger handoff without mutation.
    Prepare {
        /// Branch display ID; defaults to the interactive project cursor.
        #[cfg_attr(feature = "cli", arg(long))]
        branch: Option<String>,
    },
    /// Configure or inspect guest BCD and VirtualBox UART from a normal PowerShell.
    Guest {
        #[cfg_attr(feature = "cli", command(subcommand))]
        command: DebugGuestCommand,
    },
    /// Reject legacy host-process control commands and point to `debug connection`.
    #[cfg_attr(feature = "cli", command(hide = true))]
    Host {
        #[cfg_attr(feature = "cli", command(subcommand))]
        command: DebugHostCommand,
    },
    /// Enable guest kernel debugging and VirtualBox UART1 named-pipe transport.
    #[cfg_attr(feature = "cli", command(hide = true))]
    Enable {
        #[cfg_attr(feature = "cli", arg(long))]
        branch: Option<String>,
    },
    /// Disable guest kernel debugging and VirtualBox UART1.
    #[cfg_attr(feature = "cli", command(hide = true))]
    Disable {
        #[cfg_attr(feature = "cli", arg(long))]
        branch: Option<String>,
    },
    /// Show guest BCD, UART, VM, and stored branch debug configuration separately.
    Status {
        /// Branch display ID; defaults to the interactive project cursor.
        #[cfg_attr(feature = "cli", arg(long))]
        branch: Option<String>,
    },
    /// Print copyable classic KD/WinDbg serial-pipe commands without launching either tool.
    Connection {
        /// Branch display ID; defaults to the interactive project cursor.
        #[cfg_attr(feature = "cli", arg(long))]
        branch: Option<String>,
        /// Intentionally include the guest administrator password in the result.
        #[cfg_attr(feature = "cli", arg(long))]
        show_credential: bool,
        /// Permit credential output when stdout is not an interactive terminal.
        #[cfg_attr(feature = "cli", arg(long, requires = "show_credential"))]
        allow_redirect: bool,
    },
    /// Legacy compatibility command; WinBranch no longer starts host debuggers.
    #[cfg_attr(feature = "cli", command(hide = true))]
    Start {
        #[cfg_attr(feature = "cli", arg(long))]
        branch: Option<String>,
    },
    /// Legacy compatibility command; WinBranch no longer stops host debuggers.
    #[cfg_attr(feature = "cli", command(hide = true))]
    Stop {
        #[cfg_attr(feature = "cli", arg(long))]
        branch: Option<String>,
    },
}

#[derive(Debug)]
#[cfg_attr(feature = "cli", derive(clap::Subcommand))]
pub enum DebugGuestCommand {
    /// Enable guest BCD debugging, cold UART1 and verify the rebooted guest state.
    Enable {
        /// Branch display ID; defaults to the interactive project cursor.
        #[cfg_attr(feature = "cli", arg(long))]
        branch: Option<String>,
    },
    /// Disable guest BCD debugging and cold UART1 after a verified guest shutdown.
    Disable {
        /// Branch display ID; defaults to the interactive project cursor.
        #[cfg_attr(feature = "cli", arg(long))]
        branch: Option<String>,
    },
    /// Live-probe guest BCD/UART/VM state without persisting lifecycle changes.
    Status {
        /// Branch display ID; defaults to the interactive project cursor.
        #[cfg_attr(feature = "cli", arg(long))]
        branch: Option<String>,
    },
}

#[derive(Debug)]
#[cfg_attr(feature = "cli", derive(clap::Subcommand))]
pub enum DebugHostCommand {
    /// Legacy compatibility command; returns external-responsibility guidance.
    Start {
        /// Branch whose external debugger connection guidance is requested.
        #[cfg_attr(feature = "cli", arg(long))]
        branch: Option<String>,
    },
    /// Legacy compatibility command; returns external-responsibility guidance.
    Stop {
        /// Branch whose external debugger connection guidance is requested.
        #[cfg_attr(feature = "cli", arg(long))]
        branch: Option<String>,
    },
    /// Legacy compatibility command; use `debug connection` for the handoff.
    Status {
        /// Branch whose stored guest/host handoff is inspected.
        #[cfg_attr(feature = "cli", arg(long))]
        branch: Option<String>,
    },
}

#[derive(Debug)]
#[cfg_attr(feature = "cli", derive(clap::Subcommand))]
pub enum AgentCommand {
    /// Explicitly manage the opt-in localhost-forwarded agent TCP transport.
    Tcp {
        #[cfg_attr(feature = "cli", command(subcommand))]
        command: AgentTcpCommand,
    },
    /// Read allowlisted agent service diagnostics through Guest Control.
    Diagnostics {
        /// Branch display ID; defaults to the interactive project cursor.
        #[cfg_attr(feature = "cli", arg(long))]
        branch: Option<String>,
    },
}

#[derive(Debug)]
#[cfg_attr(feature = "cli", derive(clap::Subcommand))]
pub enum AgentTcpCommand {
    /// Enable the persisted TCP transport after VERIFIED materialization checks.
    Enable {
        /// Branch display ID; defaults to the interactive project cursor.
        #[cfg_attr(feature = "cli", arg(long))]
        branch: Option<String>,
        /// Loopback host port forwarded through the existing branch NAT NIC.
        #[cfg_attr(feature = "cli", arg(long, default_value_t = 24_921))]
        host_port: u16,
        /// Guest LocalSystem agent listener port.
        #[cfg_attr(feature = "cli", arg(long, default_value_t = 49_821))]
        guest_port: u16,
    },
    /// Show persisted and live transport state without changing it.
    Status {
        /// Branch display ID; defaults to the interactive project cursor.
        #[cfg_attr(feature = "cli", arg(long))]
        branch: Option<String>,
    },
    /// Disable only the WinBranch-owned forwarding rule and agent listener.
    Disable {
        /// Branch display ID; defaults to the interactive project cursor.
        #[cfg_attr(feature = "cli", arg(long))]
        branch: Option<String>,
    },
    /// List active allowlisted requests without mutation.
    Active {
        /// Branch display ID; defaults to the interactive project cursor.
        #[cfg_attr(feature = "cli", arg(long))]
        branch: Option<String>,
    },
    /// Request cancellation of one active agent request at a safe checkpoint.
    Cancel {
        /// Allowlisted agent request identifier returned by an earlier operation.
        request_id: String,
        /// Branch display ID; defaults to the interactive project cursor.
        #[cfg_attr(feature = "cli", arg(long))]
        branch: Option<String>,
    },
    /// Show the persisted request journal and terminal evidence.
    Journal {
        /// Allowlisted agent request identifier whose journal is inspected.
        request_id: String,
        /// Branch display ID; defaults to the interactive project cursor.
        #[cfg_attr(feature = "cli", arg(long))]
        branch: Option<String>,
    },
}

#[derive(Debug)]
#[cfg_attr(feature = "cli", derive(clap::Subcommand))]
pub enum DriverCommand {
    /// Inventory installed drivers and record immutable provenance.
    Inventory {
        /// Branch display ID; defaults to the interactive project cursor.
        #[cfg_attr(feature = "cli", arg(long))]
        branch: Option<String>,
    },
    /// Collect one active driver binary and package into immutable provenance storage.
    Collect {
        /// Exact Windows service name whose correlated driver package is collected.
        #[cfg_attr(feature = "cli", arg(long))]
        service: String,
        /// Branch display ID; defaults to the interactive project cursor.
        #[cfg_attr(feature = "cli", arg(long))]
        branch: Option<String>,
    },
}

#[derive(Debug)]
#[cfg_attr(feature = "cli", derive(clap::Subcommand))]
pub enum FileCommand {
    /// Show the bounded guest exchange root and prohibited path classes.
    Root {
        /// Branch display ID; defaults to the interactive project cursor.
        #[cfg_attr(feature = "cli", arg(long))]
        branch: Option<String>,
    },
    /// Copy a host file or directory into the bounded guest exchange root.
    Put {
        /// Existing host regular file or directory; relative paths use the workspace.
        source: PathBuf,
        /// Relative path below this branch's fixed guest exchange root.
        destination: String,
        /// Branch display ID; defaults to the interactive project cursor.
        #[cfg_attr(feature = "cli", arg(long))]
        branch: Option<String>,
        /// Create missing directories only below the bounded guest exchange root.
        #[cfg_attr(feature = "cli", arg(long))]
        create_dirs: bool,
        /// Permit replacing regular files only through the plan/hash contract.
        #[cfg_attr(feature = "cli", arg(long))]
        overwrite: bool,
        /// Probe host and guest content without writing, then print a hash-bound overwrite plan.
        #[cfg_attr(
            feature = "cli",
            arg(long, requires = "overwrite", conflicts_with = "confirm_plan")
        )]
        dry_run: bool,
        /// Overwrite only if fresh host and guest content evidence matches this hash.
        #[cfg_attr(
            feature = "cli",
            arg(
                long,
                value_name = "HASH",
                requires = "overwrite",
                conflicts_with = "dry_run"
            )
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
        #[cfg_attr(feature = "cli", arg(long))]
        branch: Option<String>,
        /// Create missing host parent directories within the selected destination.
        #[cfg_attr(feature = "cli", arg(long))]
        create_dirs: bool,
        /// Permit replacing regular host files only through the plan/hash contract.
        #[cfg_attr(feature = "cli", arg(long))]
        overwrite: bool,
        /// Probe guest source and host destination without writing, then print a hash-bound plan.
        #[cfg_attr(
            feature = "cli",
            arg(long, requires = "overwrite", conflicts_with = "confirm_plan")
        )]
        dry_run: bool,
        /// Overwrite only if fresh guest and host content evidence matches this hash.
        #[cfg_attr(
            feature = "cli",
            arg(
                long,
                value_name = "HASH",
                requires = "overwrite",
                conflicts_with = "dry_run"
            )
        )]
        confirm_plan: Option<String>,
    },
}

#[derive(Debug, Clone, Copy)]
#[cfg_attr(feature = "cli", derive(clap::ValueEnum))]
pub enum PayloadExecutionProfileArg {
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

#[derive(Debug)]
#[cfg_attr(feature = "cli", derive(clap::Subcommand))]
pub enum PayloadCommand {
    /// Stage and bind host content; requires exact --explicit project and branch targets.
    Stage {
        /// Existing host regular file or directory; relative paths use the workspace.
        source: PathBuf,
        /// Display name and, for a single file, its exact staged filename.
        #[cfg_attr(feature = "cli", arg(long))]
        name: String,
        /// Executable path relative to a staged directory; required for directories.
        #[cfg_attr(feature = "cli", arg(long, value_name = "RELATIVE_PATH"))]
        entry: Option<String>,
        /// Existing branch display ID; explicit mode requires this argument.
        #[cfg_attr(feature = "cli", arg(long))]
        branch: Option<String>,
    },
    /// List payload records bound to the active branch instance without contacting the VM.
    List {
        /// Existing branch display ID; explicit mode requires this argument.
        #[cfg_attr(feature = "cli", arg(long))]
        branch: Option<String>,
    },
    /// Show one payload record without contacting the VM.
    Show {
        /// Durable payload identifier returned by `payload stage`.
        payload_id: String,
        /// Existing branch display ID; explicit mode requires this argument.
        #[cfg_attr(feature = "cli", arg(long))]
        branch: Option<String>,
    },
    /// List durable executions of one payload without contacting the VM.
    Runs {
        /// Durable payload identifier returned by `payload stage`.
        payload_id: String,
        /// Existing branch display ID; explicit mode requires this argument.
        #[cfg_attr(feature = "cli", arg(long))]
        branch: Option<String>,
    },
    /// Show one durable payload execution, its source operation, plan, result, and receipt.
    RunShow {
        /// Durable `payload-run-...` identifier.
        run_id: String,
        /// Existing branch display ID; explicit mode requires this argument.
        #[cfg_attr(feature = "cli", arg(long))]
        branch: Option<String>,
    },
    /// Plan or run the exact entry; requires exact --explicit project and branch targets.
    Run {
        /// Durable payload identifier returned by `payload stage`.
        payload_id: String,
        /// One literal argv element; repeat to preserve exact argument boundaries.
        #[cfg_attr(feature = "cli", arg(long = "arg", allow_hyphen_values = true))]
        argv: Vec<String>,
        /// Execution timeout; system profile kills the tree, user profile requests process termination.
        #[cfg_attr(feature = "cli", arg(long, default_value_t = 900, value_parser = clap::value_parser!(u64).range(1..=86400)))]
        timeout_seconds: u64,
        /// Required execution authority; unrestricted profiles deliberately disable content filtering.
        #[cfg_attr(feature = "cli", arg(long, value_enum))]
        execution_profile: PayloadExecutionProfileArg,
        /// Print the complete hash-bound run plan without executing or persisting a run.
        #[cfg_attr(feature = "cli", arg(long, conflicts_with = "confirm_plan"))]
        dry_run: bool,
        /// Execute only if the complete fresh run plan still matches this hash.
        #[cfg_attr(
            feature = "cli",
            arg(long, value_name = "HASH", conflicts_with = "dry_run")
        )]
        confirm_plan: Option<String>,
        /// Existing branch display ID; explicit mode requires this argument.
        #[cfg_attr(feature = "cli", arg(long))]
        branch: Option<String>,
    },
    /// Safely terminalize an orphaned RUNNING payload execution without executing it again.
    RunRecover {
        /// Durable `payload-run-...` identifier left in RUNNING state.
        run_id: String,
        /// Print live liveness/result evidence and a hash-bound recovery plan.
        #[cfg_attr(feature = "cli", arg(long, conflicts_with = "confirm_plan"))]
        dry_run: bool,
        /// Recover only if the complete fresh liveness/result plan still matches this hash.
        #[cfg_attr(
            feature = "cli",
            arg(long, value_name = "HASH", conflicts_with = "dry_run")
        )]
        confirm_plan: Option<String>,
        /// Existing branch display ID; explicit mode requires this argument.
        #[cfg_attr(feature = "cli", arg(long))]
        branch: Option<String>,
    },
    /// Delete exact staged guest content while retaining payload/run audit records.
    Delete {
        /// Durable payload identifier returned by `payload stage`.
        payload_id: String,
        /// Print live manifest, active-run blockers, consequences, and a hash-bound plan.
        #[cfg_attr(feature = "cli", arg(long, conflicts_with = "confirm_plan"))]
        dry_run: bool,
        /// Delete only if the complete fresh plan still matches this hash.
        #[cfg_attr(
            feature = "cli",
            arg(long, value_name = "HASH", conflicts_with = "dry_run")
        )]
        confirm_plan: Option<String>,
        /// Existing branch display ID; explicit mode requires this argument.
        #[cfg_attr(feature = "cli", arg(long))]
        branch: Option<String>,
    },
}
