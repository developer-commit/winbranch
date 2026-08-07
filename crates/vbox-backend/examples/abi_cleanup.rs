use winbranch_vbox_backend::{BackendKind, NativeVBoxBackend};

fn main() -> anyhow::Result<()> {
    let mut arguments = std::env::args().skip(1);
    let kind: BackendKind = arguments
        .next()
        .ok_or_else(|| anyhow::anyhow!("usage: abi_cleanup <native> <machine-uuid>"))?
        .parse()?;
    let machine_id = arguments
        .next()
        .ok_or_else(|| anyhow::anyhow!("machine UUID is required"))?;
    if kind != BackendKind::Native {
        anyhow::bail!("only the native contract backend can run ABI cleanup");
    }
    let report = NativeVBoxBackend::connect()?.cleanup_abi_gate_machine(&machine_id)?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}
