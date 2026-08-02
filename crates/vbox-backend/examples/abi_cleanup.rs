use winbranch_vbox_backend::{BackendKind, connect_backend};

fn main() -> anyhow::Result<()> {
    let mut arguments = std::env::args().skip(1);
    let kind: BackendKind = arguments
        .next()
        .ok_or_else(|| anyhow::anyhow!("usage: abi_cleanup <native> <machine-uuid>"))?
        .parse()?;
    let machine_id = arguments
        .next()
        .ok_or_else(|| anyhow::anyhow!("machine UUID is required"))?;
    let report = connect_backend(kind)?.cleanup_abi_gate_machine(&machine_id)?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}
