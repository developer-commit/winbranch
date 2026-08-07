use crate::CliRenderContext;
use anyhow::Result;
use chrono::Utc;
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::HashSet;
use winbranch_application::TargetSelection;

pub(crate) fn print<T: Serialize>(context: &mut CliRenderContext, value: &T) -> Result<()> {
    let value = value_with_target_selection(context, serde_json::to_value(value)?);
    if !context.json {
        let summary = human_summary(&value).unwrap_or_else(|| generic_human_summary(&value));
        let summary = human_with_target_selection(context, summary);
        if context.verbose {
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
pub(crate) enum SnapshotViewKind {
    List,
    Tree,
    Current,
}

pub(crate) fn print_snapshot_view<T: Serialize>(
    context: &mut CliRenderContext,
    value: &T,
    kind: SnapshotViewKind,
) -> Result<()> {
    let value = value_with_target_selection(context, serde_json::to_value(value)?);
    if context.json {
        println!("{}", serde_json::to_string_pretty(&value)?);
    } else {
        let summary = human_with_target_selection(context, snapshot_view_summary(&value, kind)?);
        if context.verbose {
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

pub(crate) fn print_snapshot_show(context: &mut CliRenderContext, value: &Value) -> Result<()> {
    let value = value_with_target_selection(context, value.clone());
    if context.json {
        println!("{}", serde_json::to_string_pretty(&value)?);
    } else {
        let summary = human_with_target_selection(context, snapshot_show_summary(&value)?);
        if context.verbose {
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

pub(crate) fn value_with_target_selection(
    context: &mut CliRenderContext,
    mut value: Value,
) -> Value {
    let mut target = context.target.clone();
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
                "read_semantics":context.read_semantics,
                "locale":context.locale,
                "human_mode":if context.verbose{"verbose"}else{"concise"},
            }),
        );
    }
    context.target = target;
    value
}

pub(crate) fn human_with_target_selection(context: &CliRenderContext, summary: String) -> String {
    let semantics = context.read_semantics;
    let prefix = context
        .target
        .as_ref()
        .map(|target| format!("Target selection: {}\n", target_selection_summary(target)))
        .unwrap_or_default();
    format!("{prefix}Read semantics: {semantics}\n{summary}")
}

pub(crate) fn target_selection_summary(target: &TargetSelection) -> String {
    let project = target.project_id.as_deref().unwrap_or("-");
    let branch = target.branch_id.as_deref().unwrap_or("-");
    let branch_source = target.branch_source.unwrap_or("not-applicable");
    format!(
        "project={project} ({}) branch={branch} ({branch_source})",
        target.project_source
    )
}

pub(crate) fn generic_human_summary(value: &Value) -> String {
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

pub(crate) fn compact_value(value: &Value) -> String {
    match value {
        Value::String(value) => value.clone(),
        Value::Null => "-".to_owned(),
        other => other.to_string(),
    }
}

pub(crate) fn snapshot_view_summary(value: &Value, kind: SnapshotViewKind) -> Result<String> {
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

pub(crate) fn snapshot_show_summary(value: &Value) -> Result<String> {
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

pub(crate) fn render_snapshot_tree(
    snapshots: &[Value],
    current: Option<&str>,
    lines: &mut Vec<String>,
) {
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

pub(crate) fn render_snapshot_tree_node(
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

pub(crate) fn materialization_assurance_value(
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

pub(crate) fn verified_assurance_from_evidence_value(evidence: &Value) -> Option<&'static str> {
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

pub(crate) fn materialization_next_actions_value(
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

pub(crate) fn short_id(value: &str) -> &str {
    value.get(..value.len().min(12)).unwrap_or(value)
}

pub(crate) fn snapshot_operation_summary(
    object: &serde_json::Map<String, Value>,
) -> Option<String> {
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

pub(crate) fn append_snapshot_blockers(lines: &mut Vec<String>, blockers: Option<&Value>) {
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

pub(crate) fn append_receipt_messages(lines: &mut Vec<String>, label: &str, value: Option<&Value>) {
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

pub(crate) fn artifact_human_summary(object: &serde_json::Map<String, Value>) -> Option<String> {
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

pub(crate) fn bool_at(value: Option<&Value>) -> &'static str {
    value
        .and_then(Value::as_bool)
        .map_or("unknown", |value| if value { "yes" } else { "NO" })
}

pub(crate) fn payload_human_summary(object: &serde_json::Map<String, Value>) -> Option<String> {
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

pub(crate) fn human_summary(value: &serde_json::Value) -> Option<String> {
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

pub(crate) fn memory_policy_summary(value: Option<&serde_json::Value>) -> String {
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

pub(crate) fn operation_age_summary(value: Option<&Value>) -> String {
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

pub(crate) fn string_at<'a>(value: Option<&'a serde_json::Value>, fallback: &'a str) -> &'a str {
    value
        .and_then(serde_json::Value::as_str)
        .unwrap_or(fallback)
}

pub(crate) fn drift_count(value: Option<&serde_json::Value>) -> usize {
    value
        .and_then(serde_json::Value::as_array)
        .map_or(0, Vec::len)
}

pub(crate) fn live_state(value: Option<&serde_json::Value>) -> &'static str {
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
