use crate::*;

pub fn command_read_semantics(command: &Command) -> &'static str {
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

pub fn command_requires_project(command: &Command) -> bool {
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

#[derive(Debug, Clone, Copy)]
pub struct BranchSelection<'a> {
    pub requested: Option<&'a str>,
    pub required_in_explicit: bool,
}

pub fn command_branch_selection(command: &Command) -> Option<BranchSelection<'_>> {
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivilegeRequirement {
    Any,
    NonElevatedHypervisorControl,
}

pub fn privilege_requirement(command: &Command) -> PrivilegeRequirement {
    match command {
        Command::Privilege { .. } => PrivilegeRequirement::Any,
        command if command_uses_hypervisor(command) => {
            PrivilegeRequirement::NonElevatedHypervisorControl
        }
        _ => PrivilegeRequirement::Any,
    }
}

pub fn command_uses_hypervisor(command: &Command) -> bool {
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
