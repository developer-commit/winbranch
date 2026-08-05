use std::time::Instant;
use winbranch_vbox_backend::{BackendKind, connect_backend};

fn main() -> anyhow::Result<()> {
    let mut arguments = std::env::args().skip(1);
    let machine_id = arguments
        .next()
        .ok_or_else(|| anyhow::anyhow!("usage: snapshot_read_stress MACHINE_UUID [ITERATIONS]"))?;
    let iterations = arguments
        .next()
        .map(|value| value.parse::<u32>())
        .transpose()?
        .unwrap_or(1_000);
    if iterations == 0 || iterations > 100_000 {
        anyhow::bail!("iterations must be between 1 and 100000");
    }

    let backend = connect_backend(BackendKind::Native)?;
    let first = backend.branch_snapshot_tree(&machine_id)?;
    let expected = serde_json::to_vec(&first)?;
    let started = Instant::now();
    for iteration in 0..iterations {
        let tree = backend.branch_snapshot_tree(&machine_id)?;
        if serde_json::to_vec(&tree)? != expected {
            anyhow::bail!(
                "UNSTABLE_LIVE_STATE: snapshot tree changed during read-only stress iteration {}",
                iteration + 1
            );
        }
        let _serial = backend.serial_port_state(&machine_id)?;
        let _redirects = backend.nat_redirects(&machine_id)?;
        if iteration % 100 == 0
            && !backend
                .list_machines()?
                .iter()
                .any(|machine| machine.id == machine_id)
        {
            anyhow::bail!("machine disappeared during read-only stress test");
        }
    }
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "machine_id":machine_id,
            "iterations":iterations,
            "snapshot_nodes":first.nodes.len(),
            "current_snapshot_uuid":first.current_snapshot_id,
            "working_modified":first.current_state_modified,
            "elapsed_ms":started.elapsed().as_millis(),
            "stable":true,
        }))?
    );
    Ok(())
}
