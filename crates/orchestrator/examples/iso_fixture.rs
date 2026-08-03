use std::{fs, path::PathBuf};

use anyhow::{Context, bail};
use serde_json::json;
use winbranch_orchestrator::NativeOrchestrator;
use winbranch_state::StateStore;

fn main() -> anyhow::Result<()> {
    let workspace =
        PathBuf::from(std::env::args().nth(1).ok_or_else(|| {
            anyhow::anyhow!("usage: iso_fixture <workspace> <database> <report>")
        })?);
    let database = PathBuf::from(
        std::env::args()
            .nth(2)
            .ok_or_else(|| anyhow::anyhow!("database path is required"))?,
    );
    let report_path = PathBuf::from(
        std::env::args()
            .nth(3)
            .ok_or_else(|| anyhow::anyhow!("report path is required"))?,
    );
    let store = StateStore::open(&database)?;
    let orchestrator = NativeOrchestrator::new(
        store,
        &workspace,
        winbranch_vbox_backend::connect_default_backend,
    );
    let scan = orchestrator.scan_isos()?;
    if scan.resources.is_empty() {
        bail!("no ISO was successfully detected");
    }
    let mut persisted = Vec::new();
    for detected in &scan.resources {
        let stored = orchestrator.iso_resource(&detected.iso_id)?;
        if &stored != detected {
            bail!("SQLite ISO metadata differs from the live detection result");
        }
        persisted.push(stored);
    }
    let fixture = json!({
        "schema_version": 1,
        "kind": "live-virtualbox-7.2-iso-fixture",
        "values_are_runtime_detected": true,
        "sqlite_round_trip_match": true,
        "environment": scan.environment,
        "resources": persisted,
        "failures": scan.failures,
    });
    if let Some(parent) = report_path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&report_path, serde_json::to_vec_pretty(&fixture)?)
        .with_context(|| format!("failed to write {}", report_path.display()))?;
    println!("{}", serde_json::to_string_pretty(&fixture)?);
    Ok(())
}
