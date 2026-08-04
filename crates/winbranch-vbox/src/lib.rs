//! Minimal, Windows-only safe facade over the VirtualBox 7.2 C API.
//!
//! This crate is the only WinBranch crate allowed to use `vbox_raw`, COM
//! interface pointers, BSTR/SAFEARRAY ownership primitives, or `unsafe`.

#[cfg(windows)]
mod windows;

#[cfg(windows)]
pub use windows::{
    AbiGateReport, BaseFinalizeReport, BaseMachineResources, BaseMachineSpec, BranchCloneMode,
    BranchCloneResult, BranchSnapshotNode, BranchSnapshotResult, CloneBranchSnapshotSpec,
    DeleteBranchSnapshotSpec, DetectedImage, GuestAdditionsInfo, GuestFileCopyRequest,
    GuestProcessReport, GuestProcessRequest, IsoDetection, LinkedCloneResult, LinkedCloneSpec,
    MachineStateInfo, MachineSummary, NatRedirectRule, OwnedMachineDeleteSpec, ProgressReport,
    RestoreBranchSnapshotSpec, Result, RuntimeVersion, ScreenCapture, SerialPortState,
    SnapshotDeleteResult, SnapshotRestoreResult, SnapshotResult, SnapshotTreeReport,
    StorageAttachment, StorageMedium, TakeBranchSnapshotSpec, UnattendedInstall, VboxError,
    VirtualBox,
};

#[cfg(not(windows))]
compile_error!("winbranch-vbox supports Windows hosts only");
