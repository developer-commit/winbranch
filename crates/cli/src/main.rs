use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use serde::Serialize;
use std::{
    env,
    path::{Path, PathBuf},
};
use winbranch_orchestrator::NativeOrchestrator;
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
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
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
enum AgentCommand {
    Tcp {
        #[command(subcommand)]
        command: AgentTcpCommand,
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

fn main() {
    if let Err(error) = run() {
        eprintln!("error: {error:#}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    let workspace = absolute(&cli.workspace)?;
    let state_path = if cli.state_db.is_absolute() {
        cli.state_db.clone()
    } else {
        workspace.join(&cli.state_db)
    };
    let store = StateStore::open(&state_path)
        .with_context(|| format!("failed to open state database {}", state_path.display()))?;
    let orchestrator = NativeOrchestrator::new(store, &workspace);

    match cli.command {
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
            BaseCommand::Create { spec } => print(&orchestrator.create_base(&spec)?),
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
    }
}
