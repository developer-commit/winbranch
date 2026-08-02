use winbranch_vbox_backend::{BackendKind, connect_backend};

fn main() -> anyhow::Result<()> {
    let kind: BackendKind = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "native".to_owned())
        .parse()?;
    let backend = connect_backend(kind)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&backend.list_machines()?)?
    );
    Ok(())
}
