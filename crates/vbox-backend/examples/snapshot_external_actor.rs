use winbranch_vbox_backend::{BackendKind, TakeBranchSnapshotSpec, connect_backend};

fn required(arguments: &mut impl Iterator<Item = String>, name: &str) -> anyhow::Result<String> {
    arguments
        .next()
        .ok_or_else(|| anyhow::anyhow!("missing {name}"))
}

fn main() -> anyhow::Result<()> {
    let mut arguments = std::env::args().skip(1);
    let action = required(&mut arguments, "action")?;
    let machine_id = required(&mut arguments, "machine UUID")?;
    let name = required(&mut arguments, "snapshot name")?;
    let description = match action.as_str() {
        "take-foreign" => required(&mut arguments, "description")?,
        "take-marked" => serde_json::to_string(&serde_json::json!({
            "contract":"winbranch-branch-snapshot-v1",
            "branch_instance_id":required(&mut arguments, "branch instance ID")?,
            "vm_uuid":machine_id,
            "recipe_hash":required(&mut arguments, "recipe hash")?,
            "operation_id":required(&mut arguments, "operation ID")?,
        }))?,
        _ => anyhow::bail!(
            "usage: snapshot_external_actor take-foreign MACHINE NAME DESCRIPTION | take-marked MACHINE NAME BRANCH_INSTANCE RECIPE_HASH OPERATION_ID"
        ),
    };
    let backend = connect_backend(BackendKind::Native)?;
    let result = backend.take_branch_snapshot(&TakeBranchSnapshotSpec {
        machine_id,
        name,
        description_marker: description,
    })?;
    println!("{}", serde_json::to_string_pretty(&result)?);
    Ok(())
}
