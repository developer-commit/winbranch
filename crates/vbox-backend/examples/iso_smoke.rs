use std::path::PathBuf;

use winbranch_vbox_backend::{BackendKind, run_iso_smoke};

fn main() -> anyhow::Result<()> {
    let kind: BackendKind = std::env::args()
        .nth(1)
        .ok_or_else(|| anyhow::anyhow!("usage: iso_smoke <native> <iso-path> [iterations]"))?
        .parse()?;
    let path = PathBuf::from(
        std::env::args()
            .nth(2)
            .ok_or_else(|| anyhow::anyhow!("ISO path is required"))?,
    );
    let iterations = std::env::args()
        .nth(3)
        .map(|value| value.parse())
        .transpose()?
        .unwrap_or(64);
    let report = run_iso_smoke(kind, &path, iterations)?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    if report.obvious_growth {
        anyhow::bail!("repeated ISO detection showed obvious handle or memory growth");
    }
    Ok(())
}
