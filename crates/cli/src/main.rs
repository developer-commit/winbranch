use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use serde::Serialize;
use std::{
    env, fs,
    path::{Path, PathBuf},
    process::Command as ProcessCommand,
};
use winbranch_orchestrator::{KdnetGuestScriptOptions, NativeOrchestrator};
use winbranch_state::StateStore;

#[derive(Debug, Parser)]
#[command(
    name = "winbranch",
    version,
    about = "Rust-native Windows VM branch orchestrator"
)]
struct Cli {
    #[arg(long, default_value = ".")]
    workspace: PathBuf,
    #[arg(long, default_value = "state/winbranch.db")]
    state_db: PathBuf,
    /// Enable host-memory admission checks and require this many MiB to
    /// remain available after starting a VM.
    #[arg(long, global = true, value_name = "FREE_MIB")]
    safe: Option<u64>,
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
    /// Administrator-only lifecycle for Windows host network devices. This
    /// command family never starts, stops, or changes a VM.
    HostNetwork {
        #[command(subcommand)]
        command: HostNetworkCommand,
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
    Branch {
        #[command(subcommand)]
        command: BranchCommand,
    },
    Agent {
        #[command(subcommand)]
        command: AgentCommand,
    },
    Use {
        branch_id: String,
        #[arg(long, default_value = "winbranch-integration")]
        project: String,
    },
    Current {
        #[arg(long, default_value = "winbranch-integration")]
        project: String,
    },
    Status {
        #[arg(long)]
        branch: Option<String>,
        #[arg(long, default_value = "winbranch-integration")]
        project: String,
    },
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
        #[arg(long, default_value = "winbranch-integration")]
        project: String,
    },
    Destroy {
        branch_id: String,
        #[arg(long)]
        confirm: bool,
        #[arg(long, default_value = "winbranch-integration")]
        project: String,
    },
}

#[derive(Debug, Subcommand)]
enum PrivilegeCommand {
    Status,
}

#[derive(Debug, Subcommand)]
enum HostNetworkCommand {
    /// Create and record a project-owned Windows host-only device without
    /// opening a VM session or changing any VM configuration.
    Create {
        #[arg(long)]
        branch: String,
        #[arg(long, default_value = "winbranch-integration")]
        project: String,
    },
    /// Remove a project-owned host-only interface after normal branch destroy
    /// has unregistered the VM and deleted its media.
    Cleanup {
        #[arg(long)]
        branch: String,
        #[arg(long)]
        confirm: bool,
        #[arg(long, default_value = "winbranch-integration")]
        project: String,
    },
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
        #[arg(long, default_value = "winbranch-integration")]
        project: String,
    },
    Status {
        base_id: String,
        #[arg(long, default_value = "winbranch-integration")]
        project: String,
    },
    Destroy {
        base_id: String,
        #[arg(long)]
        confirm: bool,
        #[arg(long, default_value = "winbranch-integration")]
        project: String,
    },
}

#[derive(Debug, Subcommand)]
enum BranchCommand {
    Create {
        #[arg(long)]
        base: String,
        #[arg(long)]
        kb: Option<String>,
        #[arg(long)]
        name: Option<String>,
        #[arg(long, default_value = "winbranch-integration")]
        project: String,
    },
    Stop {
        #[arg(long)]
        branch: Option<String>,
        #[arg(long)]
        force: bool,
        #[arg(long, default_value = "winbranch-integration")]
        project: String,
    },
    Start {
        #[arg(long)]
        branch: Option<String>,
        #[arg(long, default_value = "winbranch-integration")]
        project: String,
    },
    Screenshot {
        #[arg(long)]
        branch: Option<String>,
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long, default_value = "winbranch-integration")]
        project: String,
    },
    Powershell {
        #[arg(long)]
        script: PathBuf,
        #[arg(long)]
        branch: Option<String>,
        #[arg(long, default_value_t = 900)]
        timeout_seconds: u64,
        #[arg(long, default_value = "winbranch-integration")]
        project: String,
    },
}

#[derive(Debug, Subcommand)]
enum DebugCommand {
    /// Prepare and run the isolated KDNET fixed-point relay. This never
    /// configures guest BCD and never starts a host debugger.
    Kdnet {
        #[command(subcommand)]
        command: KdnetCommand,
    },
    Enable {
        #[arg(long)]
        branch: Option<String>,
        #[arg(long, default_value = "winbranch-integration")]
        project: String,
    },
    Disable {
        #[arg(long)]
        branch: Option<String>,
        #[arg(long, default_value = "winbranch-integration")]
        project: String,
    },
    Status {
        #[arg(long)]
        branch: Option<String>,
        #[arg(long, default_value = "winbranch-integration")]
        project: String,
    },
    Connection {
        #[arg(long)]
        branch: Option<String>,
        #[arg(long)]
        show_credential: bool,
        #[arg(long, default_value = "winbranch-integration")]
        project: String,
    },
    Start {
        #[arg(long)]
        branch: Option<String>,
        #[arg(long, default_value = "winbranch-integration")]
        project: String,
    },
    Stop {
        #[arg(long)]
        branch: Option<String>,
        #[arg(long, default_value = "winbranch-integration")]
        project: String,
    },
}

#[derive(Debug, Subcommand)]
enum KdnetCommand {
    Prepare {
        #[arg(long)]
        debugger_ip: String,
        #[arg(long, default_value_t = 50_000)]
        debugger_port: u16,
        /// Guest-facing fixed-point port. It defaults away from the debugger
        /// port so a debugger running on this host can bind UDP 50000
        /// exclusively without colliding with the host-only relay socket.
        #[arg(long, default_value_t = 50_001)]
        target_port: u16,
        /// Host path for the generated branch PowerShell file. Defaults to a
        /// project/branch-specific file below diagnostics/.
        #[arg(long)]
        script_output: Option<PathBuf>,
        /// Replace a different existing script only after explicit review.
        #[arg(long)]
        overwrite_script: bool,
        #[arg(long)]
        branch: Option<String>,
        #[arg(long, default_value = "winbranch-integration")]
        project: String,
    },
    Status {
        #[arg(long)]
        branch: Option<String>,
        #[arg(long, default_value = "winbranch-integration")]
        project: String,
    },
    /// Generate the exact prepared KDNET branch script as a verified .ps1
    /// file. This does not touch VirtualBox or the guest.
    Script {
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long)]
        overwrite_script: bool,
        #[arg(long)]
        branch: Option<String>,
        #[arg(long, default_value = "winbranch-integration")]
        project: String,
    },
    /// Print, but never execute, the exact classic KD network command. The
    /// key is generated by BCDEdit inside the branch guest and is not stored.
    Connection {
        #[arg(
            long,
            required_unless_present = "key_file",
            conflicts_with = "key_file"
        )]
        key: Option<String>,
        #[arg(long, required_unless_present = "key", conflicts_with = "key")]
        key_file: Option<PathBuf>,
        #[arg(long)]
        branch: Option<String>,
        #[arg(long, default_value = "winbranch-integration")]
        project: String,
    },
    /// Run the relay in the foreground until Ctrl+C. No host debugger is
    /// started. A bounded runtime is available for acceptance tests.
    Relay {
        #[arg(long)]
        branch: Option<String>,
        #[arg(long)]
        max_runtime_seconds: Option<u64>,
        #[arg(long, default_value = "winbranch-integration")]
        project: String,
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
        #[arg(long, default_value = "winbranch-integration")]
        project: String,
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
        #[arg(long, default_value = "winbranch-integration")]
        project: String,
    },
    Status {
        #[arg(long)]
        branch: Option<String>,
        #[arg(long, default_value = "winbranch-integration")]
        project: String,
    },
    Disable {
        #[arg(long)]
        branch: Option<String>,
        #[arg(long, default_value = "winbranch-integration")]
        project: String,
    },
    Active {
        #[arg(long)]
        branch: Option<String>,
        #[arg(long, default_value = "winbranch-integration")]
        project: String,
    },
    Cancel {
        request_id: String,
        #[arg(long)]
        branch: Option<String>,
        #[arg(long, default_value = "winbranch-integration")]
        project: String,
    },
    Journal {
        request_id: String,
        #[arg(long)]
        branch: Option<String>,
        #[arg(long, default_value = "winbranch-integration")]
        project: String,
    },
}

#[derive(Debug, Subcommand)]
enum DriverCommand {
    Inventory {
        #[arg(long)]
        branch: Option<String>,
        #[arg(long, default_value = "winbranch-integration")]
        project: String,
    },
    Collect {
        #[arg(long)]
        service: String,
        #[arg(long)]
        branch: Option<String>,
        #[arg(long, default_value = "winbranch-integration")]
        project: String,
    },
}

#[derive(Debug, Subcommand)]
enum FileCommand {
    Root {
        #[arg(long)]
        branch: Option<String>,
        #[arg(long, default_value = "winbranch-integration")]
        project: String,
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
        #[arg(long, default_value = "winbranch-integration")]
        project: String,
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
        #[arg(long, default_value = "winbranch-integration")]
        project: String,
    },
}

fn main() {
    if let Err(error) = run() {
        eprintln!("error: {error:#}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let cli = Cli::parse();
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
        PrivilegeRequirement::ElevatedHostNetwork => {
            store.claim_host_execution_context(
                "host-network-admin",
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

    match cli.command {
        Command::Privilege { .. } => unreachable!("privilege status returns before DB setup"),
        Command::HostNetwork {
            command: HostNetworkCommand::Create { branch, project },
        } => print(&orchestrator.provision_branch_host_network(&project, &branch)?),
        Command::HostNetwork {
            command:
                HostNetworkCommand::Cleanup {
                    branch,
                    confirm,
                    project,
                },
        } => print(&orchestrator.cleanup_branch_host_network(&project, &branch, confirm)?),
        Command::Credential { command } => match command {
            CredentialCommand::Set {
                credential_id,
                username,
            } => {
                let password = rpassword::prompt_password("Windows VM password: ")?;
                let report =
                    orchestrator.set_credential(&credential_id, username.as_deref(), &password)?;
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
            BaseCommand::Resume {
                base_id,
                spec,
                project,
            } => print(&orchestrator.resume_base_by_id(&project, &base_id, spec.as_deref())?),
            BaseCommand::Status { base_id, project } => print(
                &orchestrator
                    .store()
                    .native_base(&project, &base_id)?
                    .ok_or_else(|| anyhow::anyhow!("base {project}/{base_id} does not exist"))?,
            ),
            BaseCommand::Destroy {
                base_id,
                confirm,
                project,
            } => print(&orchestrator.destroy_base(&project, &base_id, confirm)?),
        },
        Command::Use { branch_id, project } => {
            print(&orchestrator.set_cursor(&project, &branch_id)?)
        }
        Command::Current { project } => print(&orchestrator.current(&project)?),
        Command::Status { branch, project } => {
            print(&orchestrator.status(&project, branch.as_deref())?)
        }
        Command::Branch {
            command:
                BranchCommand::Create {
                    base,
                    kb,
                    name,
                    project,
                },
        } => print(&orchestrator.create_branch(&project, &base, kb.as_deref(), name.as_deref())?),
        Command::Branch {
            command:
                BranchCommand::Stop {
                    branch,
                    force,
                    project,
                },
        } => print(&orchestrator.stop_branch(&project, branch.as_deref(), force)?),
        Command::Branch {
            command: BranchCommand::Start { branch, project },
        } => print(&orchestrator.start_branch(&project, branch.as_deref())?),
        Command::Branch {
            command:
                BranchCommand::Screenshot {
                    branch,
                    output,
                    project,
                },
        } => print(&orchestrator.screenshot_branch(
            &project,
            branch.as_deref(),
            output.as_deref(),
        )?),
        Command::Branch {
            command:
                BranchCommand::Powershell {
                    script,
                    branch,
                    timeout_seconds,
                    project,
                },
        } => print(&orchestrator.branch_powershell(
            &project,
            branch.as_deref(),
            &script,
            std::time::Duration::from_secs(timeout_seconds),
        )?),
        Command::Agent {
            command:
                AgentCommand::Tcp {
                    command:
                        AgentTcpCommand::Enable {
                            branch,
                            host_port,
                            guest_port,
                            project,
                        },
                },
        } => print(&orchestrator.agent_tcp_enable(
            &project,
            branch.as_deref(),
            host_port,
            guest_port,
        )?),
        Command::Agent {
            command:
                AgentCommand::Tcp {
                    command: AgentTcpCommand::Status { branch, project },
                },
        } => print(&orchestrator.agent_tcp_status(&project, branch.as_deref())?),
        Command::Agent {
            command:
                AgentCommand::Tcp {
                    command: AgentTcpCommand::Disable { branch, project },
                },
        } => print(&orchestrator.agent_tcp_disable(&project, branch.as_deref())?),
        Command::Agent {
            command:
                AgentCommand::Tcp {
                    command: AgentTcpCommand::Active { branch, project },
                },
        } => print(&orchestrator.agent_tcp_active(&project, branch.as_deref())?),
        Command::Agent {
            command:
                AgentCommand::Tcp {
                    command:
                        AgentTcpCommand::Cancel {
                            request_id,
                            branch,
                            project,
                        },
                },
        } => print(&orchestrator.agent_tcp_cancel(&project, branch.as_deref(), &request_id)?),
        Command::Agent {
            command:
                AgentCommand::Tcp {
                    command:
                        AgentTcpCommand::Journal {
                            request_id,
                            branch,
                            project,
                        },
                },
        } => print(&orchestrator.agent_tcp_journal(&project, branch.as_deref(), &request_id)?),
        Command::Agent {
            command: AgentCommand::Diagnostics { branch, project },
        } => print(&orchestrator.agent_diagnostics(&project, branch.as_deref())?),
        Command::Driver {
            command: DriverCommand::Inventory { branch, project },
        } => print(&orchestrator.driver_inventory(&project, branch.as_deref())?),
        Command::Driver {
            command:
                DriverCommand::Collect {
                    service,
                    branch,
                    project,
                },
        } => print(&orchestrator.driver_collect(&project, branch.as_deref(), &service)?),
        Command::File {
            command: FileCommand::Root { branch, project },
        } => print(&orchestrator.branch_file_root(&project, branch.as_deref())?),
        Command::File {
            command:
                FileCommand::Put {
                    source,
                    destination,
                    branch,
                    create_dirs,
                    overwrite,
                    project,
                },
        } => print(&orchestrator.branch_file_put(
            &project,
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
                    project,
                },
        } => print(&orchestrator.branch_file_get(
            &project,
            branch.as_deref(),
            &source,
            &destination,
            create_dirs,
            overwrite,
        )?),
        Command::Debug {
            command:
                DebugCommand::Kdnet {
                    command:
                        KdnetCommand::Prepare {
                            debugger_ip,
                            debugger_port,
                            target_port,
                            script_output,
                            overwrite_script,
                            branch,
                            project,
                        },
                },
        } => print(&orchestrator.prepare_kdnet_relay(
            &project,
            branch.as_deref(),
            &debugger_ip,
            debugger_port,
            target_port,
            KdnetGuestScriptOptions {
                output: script_output,
                overwrite: overwrite_script,
            },
        )?),
        Command::Debug {
            command:
                DebugCommand::Kdnet {
                    command: KdnetCommand::Status { branch, project },
                },
        } => print(&orchestrator.kdnet_status(&project, branch.as_deref())?),
        Command::Debug {
            command:
                DebugCommand::Kdnet {
                    command:
                        KdnetCommand::Script {
                            output,
                            overwrite_script,
                            branch,
                            project,
                        },
                },
        } => print(&orchestrator.create_kdnet_guest_script(
            &project,
            branch.as_deref(),
            KdnetGuestScriptOptions {
                output,
                overwrite: overwrite_script,
            },
        )?),
        Command::Debug {
            command:
                DebugCommand::Kdnet {
                    command:
                        KdnetCommand::Connection {
                            key,
                            key_file,
                            branch,
                            project,
                        },
                },
        } => {
            let key = match (key, key_file) {
                (Some(key), None) => key,
                (None, Some(path)) => fs::read_to_string(&path)
                    .with_context(|| format!("failed to read KDNET key file {}", path.display()))?
                    .trim()
                    .to_owned(),
                _ => bail!("exactly one of --key or --key-file is required"),
            };
            print(&orchestrator.kdnet_connection(&project, branch.as_deref(), &key)?)
        }
        Command::Debug {
            command:
                DebugCommand::Kdnet {
                    command:
                        KdnetCommand::Relay {
                            branch,
                            max_runtime_seconds,
                            project,
                        },
                },
        } => print(&orchestrator.run_prepared_kdnet_relay(
            &project,
            branch.as_deref(),
            max_runtime_seconds,
        )?),
        Command::Debug {
            command: DebugCommand::Enable { branch, project },
        } => print(&orchestrator.debug_set_enabled(&project, branch.as_deref(), true)?),
        Command::Debug {
            command: DebugCommand::Disable { branch, project },
        } => print(&orchestrator.debug_set_enabled(&project, branch.as_deref(), false)?),
        Command::Debug {
            command: DebugCommand::Status { branch, project },
        } => print(&orchestrator.debug_status(&project, branch.as_deref())?),
        Command::Debug {
            command:
                DebugCommand::Connection {
                    branch,
                    show_credential,
                    project,
                },
        } => print(&orchestrator.debug_connection(&project, branch.as_deref(), show_credential)?),
        Command::Debug {
            command: DebugCommand::Start { branch, project },
        } => print(&orchestrator.debug_start(&project, branch.as_deref())?),
        Command::Debug {
            command: DebugCommand::Stop { branch, project },
        } => print(&orchestrator.debug_stop(&project, branch.as_deref())?),
        Command::Collect { branch, project } => {
            print(&orchestrator.collect(&project, branch.as_deref())?)
        }
        Command::Destroy {
            branch_id,
            confirm,
            project,
        } => print(&orchestrator.destroy_branch(&project, &branch_id, confirm)?),
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
struct HostProcessContext {
    username: String,
    user_sid: String,
    integrity_level: String,
    integrity_rid: u32,
    elevated: bool,
}

#[derive(Debug, Serialize)]
struct PrivilegeStatusReport {
    current: HostProcessContext,
    virtualbox_control: &'static str,
    host_network_device_lifecycle: &'static str,
    host_debugger_process_control: &'static str,
    external_debugger_connection: &'static str,
}

impl PrivilegeStatusReport {
    fn new(current: HostProcessContext) -> Self {
        Self {
            current,
            virtualbox_control: "NON_ELEVATED_ONLY: ISO, VM, Guest Control, UART, KDNET relay, and guest NIC configuration commands",
            host_network_device_lifecycle: "ELEVATED_ONLY: host-network create/cleanup may create or remove a project-owned Windows host-only device; these commands never start, stop, or configure a VM",
            host_debugger_process_control: "ELEVATED_ONLY: debug start and debug stop; these commands never initialize VBoxBackend or start a VM",
            external_debugger_connection: "ELEVATED_MANUAL: use debug connection to print the command, then run the classic debugger yourself",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PrivilegeRequirement {
    Any,
    NonElevatedVirtualBox,
    ElevatedHostNetwork,
    ElevatedDebugger,
}

fn privilege_requirement(command: &Command) -> PrivilegeRequirement {
    match command {
        Command::Privilege { .. } => PrivilegeRequirement::Any,
        Command::HostNetwork { .. } => PrivilegeRequirement::ElevatedHostNetwork,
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
        | Command::Agent { .. }
        | Command::Status { .. }
        | Command::Driver { .. }
        | Command::File { .. }
        | Command::Collect { .. }
        | Command::Destroy { .. } => true,
        Command::Debug { command } => matches!(
            command,
            DebugCommand::Kdnet {
                command: KdnetCommand::Prepare { .. }
                    | KdnetCommand::Status { .. }
                    | KdnetCommand::Relay { .. },
            } | DebugCommand::Enable { .. }
                | DebugCommand::Disable { .. }
                | DebugCommand::Status { .. }
        ),
        Command::Privilege { .. }
        | Command::HostNetwork { .. }
        | Command::Credential { .. }
        | Command::Iso {
            command: IsoCommand::List | IsoCommand::Inspect { .. },
        }
        | Command::Base {
            command: BaseCommand::Status { .. },
        }
        | Command::Use { .. }
        | Command::Current { .. } => false,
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
        PrivilegeRequirement::ElevatedHostNetwork => {
            if !context.elevated {
                bail!(
                    "PRIVILEGE_REQUIRED: host-network create/cleanup changes a Windows host PnP network device and VirtualBox DHCP service, so it must run from an Administrator PowerShell. This path never starts, stops, attaches a NIC to, or changes a VM"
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
    })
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
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let kdnet = Cli::try_parse_from([
            "winbranch",
            "debug",
            "kdnet",
            "prepare",
            "--debugger-ip",
            "172.30.1.90",
            "--branch",
            "branch-1",
        ])
        .expect("KDNET fixed-point preparation command is accepted");
        assert!(matches!(
            kdnet.command,
            Command::Debug {
                command: DebugCommand::Kdnet {
                    command: KdnetCommand::Prepare {
                        debugger_port: 50_000,
                        target_port: 50_001,
                        ..
                    }
                }
            }
        ));
        let kdnet_connection = Cli::try_parse_from([
            "winbranch",
            "debug",
            "kdnet",
            "connection",
            "--key",
            "a.b.c.d",
            "--branch",
            "branch-1",
        ])
        .expect("KDNET manual connection output command is accepted");
        assert!(matches!(
            kdnet_connection.command,
            Command::Debug {
                command: DebugCommand::Kdnet {
                    command: KdnetCommand::Connection { .. }
                }
            }
        ));
        let kdnet_script = Cli::try_parse_from([
            "winbranch",
            "debug",
            "kdnet",
            "script",
            "--output",
            "diagnostics/kdnet.ps1",
            "--branch",
            "branch-1",
        ])
        .expect("KDNET script generation command is accepted");
        assert!(matches!(
            kdnet_script.command,
            Command::Debug {
                command: DebugCommand::Kdnet {
                    command: KdnetCommand::Script { .. }
                }
            }
        ));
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
    }

    #[test]
    fn safe_memory_reserve_is_a_global_opt_in_value() {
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
        assert!(Cli::try_parse_from(["winbranch", "branch", "start", "--safe",]).is_err());
    }

    #[test]
    fn privilege_boundaries_separate_vbox_and_debugger_process_control() {
        let branch_start = Cli::try_parse_from(["winbranch", "branch", "start"]).unwrap();
        assert!(command_uses_virtualbox(&branch_start.command));
        assert_eq!(
            privilege_requirement(&branch_start.command),
            PrivilegeRequirement::NonElevatedVirtualBox
        );

        let kdnet_prepare = Cli::try_parse_from([
            "winbranch",
            "debug",
            "kdnet",
            "prepare",
            "--debugger-ip",
            "172.30.1.82",
        ])
        .unwrap();
        assert!(command_uses_virtualbox(&kdnet_prepare.command));
        assert_eq!(
            privilege_requirement(&kdnet_prepare.command),
            PrivilegeRequirement::NonElevatedVirtualBox
        );

        let debugger_start = Cli::try_parse_from(["winbranch", "debug", "start"]).unwrap();
        assert!(!command_uses_virtualbox(&debugger_start.command));
        assert_eq!(
            privilege_requirement(&debugger_start.command),
            PrivilegeRequirement::ElevatedDebugger
        );

        let host_network = Cli::try_parse_from([
            "winbranch",
            "host-network",
            "cleanup",
            "--branch",
            "branch-1",
            "--confirm",
        ])
        .unwrap();
        assert!(!command_uses_virtualbox(&host_network.command));
        assert_eq!(
            privilege_requirement(&host_network.command),
            PrivilegeRequirement::ElevatedHostNetwork
        );

        let connection = Cli::try_parse_from(["winbranch", "debug", "connection"]).unwrap();
        assert_eq!(
            privilege_requirement(&connection.command),
            PrivilegeRequirement::Any
        );

        let kdnet_connection = Cli::try_parse_from([
            "winbranch",
            "debug",
            "kdnet",
            "connection",
            "--key",
            "a.b.c.d",
        ])
        .unwrap();
        assert!(!command_uses_virtualbox(&kdnet_connection.command));
        assert_eq!(
            privilege_requirement(&kdnet_connection.command),
            PrivilegeRequirement::Any
        );

        let kdnet_script = Cli::try_parse_from(["winbranch", "debug", "kdnet", "script"]).unwrap();
        assert!(!command_uses_virtualbox(&kdnet_script.command));
        assert_eq!(
            privilege_requirement(&kdnet_script.command),
            PrivilegeRequirement::Any
        );

        let privilege = Cli::try_parse_from(["winbranch", "privilege", "status"]).unwrap();
        assert_eq!(
            privilege_requirement(&privilege.command),
            PrivilegeRequirement::Any
        );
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
        let host_network = Cli::try_parse_from([
            "winbranch",
            "host-network",
            "cleanup",
            "--branch",
            "branch-1",
            "--confirm",
        ])
        .unwrap();
        assert!(enforce_privilege_boundary(&host_network.command, &normal).is_err());
        assert!(enforce_privilege_boundary(&host_network.command, &elevated).is_ok());
    }
}
