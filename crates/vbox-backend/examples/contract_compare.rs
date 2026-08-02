use std::{fs, path::PathBuf};

use anyhow::Context;
use winbranch_vbox_backend::{BackendContractReport, compare_backend_contracts};

fn main() -> anyhow::Result<()> {
    let mut arguments = std::env::args().skip(1);
    let legacy_path = PathBuf::from(arguments.next().ok_or_else(|| {
        anyhow::anyhow!("usage: contract_compare <legacy.json> <native.json> <comparison.json>")
    })?);
    let native_path = PathBuf::from(
        arguments
            .next()
            .ok_or_else(|| anyhow::anyhow!("native report is required"))?,
    );
    let output_path = PathBuf::from(
        arguments
            .next()
            .ok_or_else(|| anyhow::anyhow!("comparison output is required"))?,
    );
    let legacy: BackendContractReport = serde_json::from_slice(
        &fs::read(&legacy_path)
            .with_context(|| format!("failed to read {}", legacy_path.display()))?,
    )?;
    let native: BackendContractReport = serde_json::from_slice(
        &fs::read(&native_path)
            .with_context(|| format!("failed to read {}", native_path.display()))?,
    )?;
    let comparison = compare_backend_contracts(&legacy, &native)?;
    if let Some(parent) = output_path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&output_path, serde_json::to_vec_pretty(&comparison)?)?;
    println!("{}", serde_json::to_string_pretty(&comparison)?);
    Ok(())
}
