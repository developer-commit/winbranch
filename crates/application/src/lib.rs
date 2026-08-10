mod command;
mod context;
mod dispatch;
mod error;
mod execution;
mod operation;
mod outcome;
mod platform;
mod policy;
mod query;
mod runtime;
mod target;
mod tracking;

pub use command::*;
pub use context::*;
pub use dispatch::PresentationHint;
pub use error::{
    ApplicationError, error_catalog, error_details, error_next_actions, machine_error_code,
};
pub use execution::*;
pub use operation::{
    OperationHandle, OperationSnapshot, OperationStatus, ProgressEvent, operation_stage_value,
};
pub use outcome::*;
pub use platform::{HostProcessContext, detect_host_process_context};
pub use policy::command_read_semantics;
pub use query::*;
pub use runtime::*;
pub use target::syntactic_target_selection;

pub(crate) use dispatch::dispatch_command;
pub(crate) use error::{operation_error_code, operation_error_is_retryable};
pub(crate) use operation::{
    cancel_operation, operation_list_report, operation_show_report, watch_operation,
};
pub(crate) use platform::{OwnerProcessProbe, probe_owner_process};
pub(crate) use policy::{command_branch_selection, command_requires_project};
pub(crate) use tracking::tracked_operation_spec;

#[cfg(feature = "test-support")]
pub use dispatch::{
    filesystem_path_evidence, guest_destination_evidence_paths,
    reject_host_debugger_process_control,
};
#[cfg(not(feature = "test-support"))]
pub(crate) use error::{operation_failure_next_actions, operation_failure_safe_state};
#[cfg(feature = "test-support")]
pub use error::{operation_failure_next_actions, operation_failure_safe_state};
#[cfg(not(feature = "test-support"))]
pub(crate) use operation::{recover_operation, resume_operation};
#[cfg(feature = "test-support")]
pub use operation::{recover_operation, resume_operation};
#[cfg(not(feature = "test-support"))]
pub(crate) use platform::enforce_privilege_boundary;
#[cfg(feature = "test-support")]
pub use platform::{
    current_process_started_at, enforce_privilege_boundary, extract_integrity_rid, extract_sid,
};
#[cfg(feature = "test-support")]
pub use policy::{PrivilegeRequirement, command_uses_hypervisor, privilege_requirement};
#[cfg(not(feature = "test-support"))]
pub(crate) use policy::{PrivilegeRequirement, privilege_requirement};
#[cfg(feature = "test-support")]
pub use target::{
    resolve_project, resolve_target_selection, validate_explicit_intent, validate_explicit_target,
};
#[cfg(not(feature = "test-support"))]
pub(crate) use target::{resolve_project, resolve_target_selection, validate_explicit_target};
