use std::{fs, path::PathBuf};

use anyhow::Context;
use winbranch_vbox_backend::{BackendKind, run_backend_contract};

fn main() -> anyhow::Result<()> {
    let mut arguments = std::env::args().skip(1);
    let kind: BackendKind = arguments
        .next()
        .ok_or_else(|| {
            anyhow::anyhow!(
                "usage: contract_gate <native> <gate-directory> <report.json> [iso-path] [iterations]"
            )
        })?
        .parse()?;
    let gate_directory = PathBuf::from(
        arguments
            .next()
            .ok_or_else(|| anyhow::anyhow!("gate directory is required"))?,
    );
    let report_path = PathBuf::from(
        arguments
            .next()
            .ok_or_else(|| anyhow::anyhow!("report path is required"))?,
    );
    let iso_path = arguments.next().map(PathBuf::from);
    let iterations = arguments
        .next()
        .map(|value| value.parse())
        .transpose()?
        .unwrap_or(64);

    fs::create_dir_all(&gate_directory)
        .with_context(|| format!("failed to create {}", gate_directory.display()))?;
    let report = run_backend_contract(kind, iso_path.as_deref(), &gate_directory, iterations)?;
    if let Some(parent) = report_path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&report_path, serde_json::to_vec_pretty(&report)?)
        .with_context(|| format!("failed to write {}", report_path.display()))?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}
