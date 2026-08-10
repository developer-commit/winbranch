# Hypervisor provider extension boundary

WinBranch currently ships and registers exactly one provider: `virtualbox`.
The registration seam does not claim support for VMware or Hyper-V and does
not expose any of their functionality.

The `winbranch-api` composition root owns the provider catalog. Each entry
supplies:

- a stable provider ID;
- a durable host execution-context scope;
- a backend factory returning the vendor-neutral `HypervisorBackend` port;
- the provider's host process security validator; and
- a human-readable control policy for diagnostics.

`ApplicationRuntime` receives the selected registration rather than importing
a concrete adapter. The state database is permanently bound to the selected
provider on first use. Switching providers therefore requires a separate state
database or an explicit migration; provider-specific VM, disk, and snapshot
identifiers are never silently reinterpreted.

To add a future provider, implement it in a separate adapter crate and add one
entry to the server catalog. Do not add placeholder registrations or no-op
implementations. A provider is registered only after it passes the existing
backend contract and provider-specific live tests.

The current product contract remains intentionally concrete. Capability
negotiation and provider-neutral migration of historical VirtualBox snapshot
evidence are deferred until a second provider demonstrates an actual semantic
difference. This avoids expanding the product surface in anticipation of a
hypothetical implementation.
