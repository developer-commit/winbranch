use std::path::PathBuf;

use winbranch_vbox_backend::{BackendKind, NativeVBoxBackend};

fn main() -> anyhow::Result<()> {
    let kind: BackendKind = std::env::args()
        .nth(1)
        .ok_or_else(|| anyhow::anyhow!("usage: abi_gate <native> <isolated-directory>"))?
        .parse()?;
    let directory = PathBuf::from(
        std::env::args()
            .nth(2)
            .ok_or_else(|| anyhow::anyhow!("isolated directory is required"))?,
    );
    if kind != BackendKind::Native {
        anyhow::bail!("only the native contract backend can run the ABI gate");
    }
    let report = NativeVBoxBackend::connect()?.run_abi_gate(&directory)?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}
