//! Minimal, Windows-only safe facade over the VirtualBox 7.2 C API.
//!
//! This crate is the only WinBranch crate allowed to use `vbox_raw`, COM
//! interface pointers, BSTR/SAFEARRAY ownership primitives, or `unsafe`.

#[cfg(windows)]
mod windows;

#[cfg(windows)]
pub use windows::{
    AbiGateReport, BaseFinalizeReport, BaseMachineResources, BaseMachineSpec, DetectedImage,
    GuestAdditionsInfo, GuestFileCopyRequest, GuestProcessReport, GuestProcessRequest,
    HostOnlyAttachmentReport, HostOnlyNetworkSpec, HostOnlyNetworkState, IsoDetection,
    LinkedCloneResult, LinkedCloneSpec, MachineStateInfo, MachineSummary, NatRedirectRule,
    NetworkAdapterState, OwnedMachineDeleteSpec, ProgressReport, Result, RuntimeVersion,
    ScreenCapture, SerialPortState, SnapshotResult, UnattendedInstall, VboxError, VirtualBox,
};

#[cfg(not(windows))]
compile_error!("winbranch-vbox supports Windows hosts only");
