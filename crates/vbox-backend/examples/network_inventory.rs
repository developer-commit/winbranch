use anyhow::Result;
use serde::Serialize;
use winbranch_hypervisor::HypervisorBackend;
use winbranch_vbox_backend::ProjectVBoxBackend;

#[derive(Serialize)]
struct Report {
    host_only_networks: Vec<winbranch_hypervisor::HostOnlyNetworkState>,
    adapters: Vec<winbranch_hypervisor::NetworkAdapterState>,
}

fn main() -> Result<()> {
    eprintln!("network-inventory:connect");
    let backend = ProjectVBoxBackend::connect()?;
    eprintln!("network-inventory:query");
    let machine_id = std::env::args().nth(1);
    let adapters = if let Some(machine_id) = machine_id {
        vec![
            backend.network_adapter_state(&machine_id, 0)?,
            backend.network_adapter_state(&machine_id, 1)?,
        ]
    } else {
        Vec::new()
    };
    let report = Report {
        host_only_networks: backend.host_only_networks()?,
        adapters,
    };
    eprintln!("network-inventory:complete");
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}
