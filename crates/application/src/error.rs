use crate::TargetSelection;
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fmt;

#[derive(Debug, Serialize)]
pub struct ApplicationError {
    pub code: String,
    pub category: &'static str,
    pub technical_message: String,
    pub retryable: bool,
    pub safe_state: &'static str,
    pub operation_id: Option<String>,
    pub target: Option<TargetSelection>,
    pub details: BTreeMap<String, String>,
    pub next_actions: Vec<String>,
}

impl ApplicationError {
    pub fn from_anyhow(
        error: anyhow::Error,
        operation_id: Option<String>,
        target: Option<TargetSelection>,
    ) -> Self {
        let technical_message = format!("{error:#}");
        let code =
            machine_error_code(&technical_message).unwrap_or_else(|| "PRECONDITION_FAILED".into());
        let (category, retryable, safe_state) = error_catalog(&code);
        let next_actions = error_next_actions(
            &code,
            &technical_message,
            operation_id.as_deref(),
            target.as_ref(),
        );
        Self {
            code,
            category,
            technical_message: technical_message.clone(),
            retryable,
            safe_state,
            operation_id,
            target,
            details: error_details(&technical_message),
            next_actions,
        }
    }
}

impl fmt::Display for ApplicationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.technical_message)
    }
}

impl std::error::Error for ApplicationError {}

pub fn operation_error_code(message: &str) -> String {
    machine_error_code(message).unwrap_or_else(|| "OPERATION_FAILED".to_owned())
}

pub fn machine_error_code(message: &str) -> Option<String> {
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

pub fn error_details(message: &str) -> BTreeMap<String, String> {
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

pub fn error_catalog(code: &str) -> (&'static str, bool, &'static str) {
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

pub fn error_next_actions(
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

pub fn operation_error_is_retryable(error_code: &str) -> bool {
    matches!(
        error_code,
        "ENVIRONMENT_BLOCKED"
            | "GUEST_CONTROL_UNAVAILABLE"
            | "HOST_MEMORY_BLOCKED"
            | "OPERATION_TIMEOUT"
            | "TRANSPORT_UNAVAILABLE"
    )
}

pub fn operation_failure_safe_state(error_code: &str) -> &'static str {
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

pub fn operation_failure_next_actions(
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
    let mut actions = error_next_actions(error_code, message, Some(operation_id), Some(&target));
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
