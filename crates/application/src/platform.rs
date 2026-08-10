use crate::{Command, HypervisorProviderRegistration, PrivilegeRequirement, privilege_requirement};
use anyhow::{Context, Result, bail};
use serde::Serialize;
use std::process::Command as ProcessCommand;
use windows_sys::Win32::{
    Foundation::{
        CloseHandle, ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER, FILETIME, GetLastError,
    },
    System::Threading::{GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION},
};

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct HostProcessContext {
    pub username: String,
    pub user_sid: String,
    pub integrity_level: String,
    pub integrity_rid: u32,
    pub elevated: bool,
    pub process_started_at: u64,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(tag = "state", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum OwnerProcessProbe {
    Alive { process_started_at: u64 },
    NotRunning,
    Inaccessible { os_error: u32 },
}

pub fn enforce_privilege_boundary(
    command: &Command,
    context: &HostProcessContext,
    provider: HypervisorProviderRegistration,
) -> Result<()> {
    match privilege_requirement(command) {
        PrivilegeRequirement::Any => Ok(()),
        PrivilegeRequirement::HypervisorControl => provider.validate_host_context(context),
    }
}

#[cfg(windows)]
pub fn detect_host_process_context() -> Result<HostProcessContext> {
    let username = run_whoami(&[])?;
    let user = run_whoami(&["/user", "/fo", "csv", "/nh"])?;
    let groups = run_whoami(&["/groups", "/fo", "csv", "/nh"])?;
    let user_sid = extract_sid(&user, "S-1-5-")
        .ok_or_else(|| anyhow::anyhow!("whoami did not return the current Windows user SID"))?;
    let integrity_rid = extract_integrity_rid(&groups)
        .ok_or_else(|| anyhow::anyhow!("whoami did not return a mandatory integrity SID"))?;
    let integrity_level = match integrity_rid {
        0x0000 => "untrusted",
        0x1000 => "low",
        0x2000 => "medium",
        0x2100 => "medium-plus",
        0x3000 => "high",
        0x4000 => "system",
        _ => "unknown",
    }
    .to_owned();
    Ok(HostProcessContext {
        username: username.trim().to_owned(),
        user_sid,
        integrity_level,
        integrity_rid,
        elevated: integrity_rid >= 0x3000,
        process_started_at: current_process_started_at()?,
    })
}

#[cfg(windows)]
pub fn current_process_started_at() -> Result<u64> {
    match probe_owner_process(std::process::id())? {
        OwnerProcessProbe::Alive { process_started_at } => Ok(process_started_at),
        state => bail!("current process identity probe returned {state:?}"),
    }
}

#[cfg(windows)]
pub fn probe_owner_process(pid: u32) -> Result<OwnerProcessProbe> {
    // SAFETY: the handle is opened read-only for one PID, every successful
    // open is closed, and all FILETIME output buffers are valid for the call.
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            let error = GetLastError();
            return match error {
                ERROR_INVALID_PARAMETER => Ok(OwnerProcessProbe::NotRunning),
                ERROR_ACCESS_DENIED => Ok(OwnerProcessProbe::Inaccessible { os_error: error }),
                _ => Err(std::io::Error::from_raw_os_error(error as i32).into()),
            };
        }
        let mut creation = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        let mut exit = creation;
        let mut kernel = creation;
        let mut user = creation;
        let succeeded = GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user);
        let process_error = (succeeded == 0).then(|| GetLastError());
        let close_result = CloseHandle(handle);
        if let Some(error) = process_error {
            return Err(std::io::Error::from_raw_os_error(error as i32).into());
        }
        if close_result == 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        if exit.dwLowDateTime != 0 || exit.dwHighDateTime != 0 {
            return Ok(OwnerProcessProbe::NotRunning);
        }
        Ok(OwnerProcessProbe::Alive {
            process_started_at: (u64::from(creation.dwHighDateTime) << 32)
                | u64::from(creation.dwLowDateTime),
        })
    }
}

#[cfg(not(windows))]
pub fn probe_owner_process(_pid: u32) -> Result<OwnerProcessProbe> {
    bail!("ENVIRONMENT_BLOCKED: owner process recovery requires Windows")
}

#[cfg(not(windows))]
pub fn detect_host_process_context() -> Result<HostProcessContext> {
    bail!("ENVIRONMENT_BLOCKED: WinBranch host privilege detection requires Windows")
}

#[cfg(windows)]
fn run_whoami(arguments: &[&str]) -> Result<String> {
    let output = ProcessCommand::new("whoami.exe")
        .args(arguments)
        .output()
        .context("failed to execute whoami.exe for privilege detection")?;
    if !output.status.success() {
        bail!(
            "whoami.exe privilege detection failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    // `whoami.exe` follows the active Windows console code page rather than
    // guaranteeing UTF-8.  WinBranch parses only ASCII SID tokens from the
    // localized CSV output, so a lossy owned conversion is both sufficient
    // and independent of the host language.
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

pub fn extract_sid(value: &str, prefix: &str) -> Option<String> {
    value
        .split(|character: char| !(character.is_ascii_alphanumeric() || character == '-'))
        .find(|part| part.starts_with(prefix))
        .map(str::to_owned)
}

pub fn extract_integrity_rid(value: &str) -> Option<u32> {
    value
        .split(|character: char| !(character.is_ascii_alphanumeric() || character == '-'))
        .filter_map(|part| part.strip_prefix("S-1-16-"))
        .filter_map(|rid| rid.parse::<u32>().ok())
        .max()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BackendFactory, IsoCommand, ProjectCommand};
    use winbranch_hypervisor::HypervisorBackend;

    fn backend() -> Result<Box<dyn HypervisorBackend>> {
        bail!("backend is not used by privilege-policy tests")
    }

    fn reject_context(_context: &HostProcessContext) -> Result<()> {
        bail!("TEST_PROVIDER_POLICY: rejected")
    }

    fn provider() -> HypervisorProviderRegistration {
        HypervisorProviderRegistration::new(
            "test",
            "test-control",
            "TEST_ONLY",
            backend as BackendFactory,
            reject_context,
        )
    }

    fn context() -> HostProcessContext {
        HostProcessContext {
            username: "test".to_owned(),
            user_sid: "S-1-test".to_owned(),
            integrity_level: "medium".to_owned(),
            integrity_rid: 0x2000,
            elevated: false,
            process_started_at: 1,
        }
    }

    #[test]
    fn hypervisor_commands_delegate_process_policy_to_the_registered_provider() {
        let error = enforce_privilege_boundary(
            &Command::Iso {
                command: IsoCommand::Scan,
            },
            &context(),
            provider(),
        )
        .unwrap_err();
        assert!(error.to_string().contains("TEST_PROVIDER_POLICY"));

        enforce_privilege_boundary(
            &Command::Project {
                command: ProjectCommand::List,
            },
            &context(),
            provider(),
        )
        .unwrap();
    }
}
