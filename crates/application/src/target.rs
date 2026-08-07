use crate::{
    Command, PayloadCommand, SnapshotCommand, TargetSelection, command_branch_selection,
    command_requires_project,
};
use anyhow::{Result, bail};
use winbranch_state::StateStore;

pub fn validate_explicit_target(
    command: &Command,
    requested_project: Option<&str>,
    explicit: bool,
) -> Result<()> {
    if explicit
        && command_branch_selection(command).is_some_and(|selection| {
            selection.required_in_explicit && selection.requested.is_none()
        })
    {
        bail!(
            "USAGE_ERROR: --explicit requires --branch BRANCH_ID for this branch-scoped command; cursor selection is disabled for automation"
        );
    }
    if explicit
        && command_requires_project(command)
        && requested_project.map(str::trim).is_none_or(str::is_empty)
    {
        bail!(
            "USAGE_ERROR: --explicit requires --project PROJECT_ID for this command; global options may be placed before or after the subcommand"
        );
    }
    validate_explicit_intent(command, explicit)
}

pub fn validate_explicit_intent(command: &Command, explicit: bool) -> Result<()> {
    if matches!(
        command,
        Command::Payload {
            command: PayloadCommand::Stage { .. }
                | PayloadCommand::Run { .. }
                | PayloadCommand::RunRecover { .. }
                | PayloadCommand::Delete { .. }
        } | Command::Snapshot {
            command: SnapshotCommand::PayloadTest { .. }
        }
    ) && !explicit
    {
        bail!(
            "USAGE_ERROR: payload stage, run, run-recover, delete, and snapshot payload-test require --explicit together with exact --project and --branch targets"
        );
    }
    Ok(())
}

pub fn syntactic_target_selection(
    command: &Command,
    requested_project: Option<&str>,
) -> TargetSelection {
    let branch = command_branch_selection(command);
    TargetSelection {
        project_id: requested_project.map(str::to_owned),
        project_source: if requested_project.is_some() {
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
    }
}

pub fn resolve_project(
    store: &StateStore,
    requested: Option<&str>,
    explicit: bool,
) -> Result<String> {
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

pub fn resolve_target_selection(
    command: &Command,
    requested_project: Option<&str>,
    explicit: bool,
    store: &StateStore,
    selected_project: Option<&str>,
) -> Result<TargetSelection> {
    let project_source = if !command_requires_project(command) {
        "not-applicable"
    } else if requested_project.is_some() {
        "argument"
    } else if selected_project.is_some() && store.current_project()?.as_deref() == selected_project
    {
        "workspace-project-cursor"
    } else {
        "unique-project-auto"
    };
    let branch_selection = command_branch_selection(command);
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

    if let Some(selection) = branch_selection {
        if explicit && selection.required_in_explicit && selection.requested.is_none() {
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
    Ok(target)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_payload_requires_exact_project_and_branch() {
        let command = Command::Payload {
            command: PayloadCommand::List { branch: None },
        };
        let error = validate_explicit_target(&command, Some("project"), true).unwrap_err();
        assert!(error.to_string().contains("--branch"));

        let command = Command::Payload {
            command: PayloadCommand::List {
                branch: Some("branch".to_owned()),
            },
        };
        let error = validate_explicit_target(&command, None, true).unwrap_err();
        assert!(error.to_string().contains("--project"));
    }
}
