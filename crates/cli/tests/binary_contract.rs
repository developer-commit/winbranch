use serde_json::Value;
use std::process::{Command, Output};

fn run(workspace: &std::path::Path, arguments: &[&str]) -> Output {
    run_mode(workspace, arguments, true)
}

fn run_mode(workspace: &std::path::Path, arguments: &[&str], json: bool) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_winbranch"));
    command
        .args(arguments)
        .arg("--workspace")
        .arg(workspace)
        .arg("--state-db")
        .arg("state.db");
    if json {
        command.arg("--json");
    }
    command.output().expect("run winbranch binary")
}

fn assert_error(output: Output, exit: i32, code: &str, category: &str) -> Value {
    assert_eq!(output.status.code(), Some(exit));
    assert!(
        output.stderr.is_empty(),
        "JSON error contract must not emit stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let value: Value = serde_json::from_slice(&output.stdout).expect("stdout is one JSON value");
    assert_eq!(value["schema_version"], 1);
    assert_eq!(value["kind"], "winbranch_error");
    assert_eq!(value["code"], code);
    assert_eq!(value["category"], category);
    value
}

#[test]
fn human_verbose_jsonl_and_locale_contracts_are_separate() {
    let workspace = tempfile::tempdir().unwrap();
    let store = winbranch_state::StateStore::open(&workspace.path().join("state.db")).unwrap();
    store
        .save_project("lab", "recipe", &serde_json::json!({}))
        .unwrap();
    drop(store);

    let human = run_mode(workspace.path(), &["project", "current"], false);
    assert!(human.status.success());
    assert!(human.stderr.is_empty());
    let human_text = String::from_utf8(human.stdout).unwrap();
    assert!(human_text.contains("Read semantics: pure-state-read"));
    assert!(!human_text.trim_start().starts_with('{'));

    let verbose = run_mode(
        workspace.path(),
        &["project", "current", "--verbose"],
        false,
    );
    assert!(verbose.status.success());
    assert!(
        String::from_utf8(verbose.stdout)
            .unwrap()
            .contains("Structured details:")
    );

    let events = run_mode(
        workspace.path(),
        &["project", "use", "lab", "--events", "jsonl"],
        true,
    );
    assert!(events.status.success());
    let final_value: Value = serde_json::from_slice(&events.stdout).unwrap();
    assert_eq!(final_value["current_project"], "lab");
    let event_text = String::from_utf8(events.stderr).unwrap();
    assert!(!event_text.trim().is_empty());
    for line in event_text.lines() {
        let event: Value = serde_json::from_str(line).unwrap();
        assert_eq!(event["kind"], "winbranch_progress");
        assert_eq!(event["schema_version"], 1);
    }

    let localized = run_mode(
        workspace.path(),
        &[
            "snapshot",
            "current",
            "--explicit",
            "--project",
            "lab",
            "--locale",
            "ko",
        ],
        true,
    );
    assert_eq!(localized.status.code(), Some(2));
    assert!(localized.stderr.is_empty());
    let localized: Value = serde_json::from_slice(&localized.stdout).unwrap();
    assert_eq!(localized["locale"], "ko");
    assert_eq!(localized["code"], "USAGE_ERROR");
    assert!(localized["message"].as_str().unwrap().contains("올바르지"));
    assert!(
        localized["technical_message"]
            .as_str()
            .unwrap()
            .contains("--branch")
    );
}

#[test]
fn json_errors_have_stable_stdout_stderr_and_exit_contracts() {
    let workspace = tempfile::tempdir().unwrap();

    let usage = assert_error(
        run(
            workspace.path(),
            &["snapshot", "current", "--explicit", "--project", "lab"],
        ),
        2,
        "USAGE_ERROR",
        "usage",
    );
    assert_eq!(usage["safe_state"], "NO_SIDE_EFFECTS_STARTED");
    assert_eq!(usage["target"]["project_id"], "lab");

    let precondition = assert_error(
        run(
            workspace.path(),
            &[
                "artifact",
                "verify",
                "artifact-does-not-exist",
                "--project",
                "lab",
            ],
        ),
        3,
        "ARTIFACT_NOT_FOUND",
        "precondition",
    );
    assert_eq!(precondition["retryable"], false);

    let unknown_branch = assert_error(
        run(
            workspace.path(),
            &[
                "artifact",
                "list",
                "--branch",
                "branch-does-not-exist",
                "--project",
                "lab",
            ],
        ),
        3,
        "ARTIFACT_BRANCH_NOT_FOUND",
        "precondition",
    );
    assert_eq!(unknown_branch["safe_state"], "NO_UNCONFIRMED_SIDE_EFFECTS");

    let user_action = assert_error(
        run(
            workspace.path(),
            &["credential", "reveal", "missing-credential"],
        ),
        5,
        "SECRET_REDIRECT_BLOCKED",
        "user-action",
    );
    assert!(
        user_action["next_actions"]
            .as_array()
            .is_some_and(|actions| !actions.is_empty())
    );
}
