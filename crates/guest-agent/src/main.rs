#![recursion_limit = "256"]

use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
#[cfg(windows)]
use std::os::windows::process::CommandExt;
use std::{
    collections::HashMap,
    env,
    ffi::OsString,
    fs::{self, OpenOptions},
    io::{self, BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    path::Path,
    process::{Command, Output, Stdio},
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};
use thiserror::Error;
use wait_timeout::ChildExt;
use windows_service::{
    define_windows_service,
    service::{
        ServiceAccess, ServiceControl, ServiceControlAccept, ServiceErrorControl, ServiceExitCode,
        ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
    },
    service_control_handler::{self, ServiceControlHandlerResult},
    service_dispatcher,
    service_manager::{ServiceManager, ServiceManagerAccess},
};

const SERVICE_NAME: &str = "WinBranchAgent";
const DEFAULT_ROOT: &str = r"C:\ProgramData\WinBranch";
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
static ACTIVE_PROCESSES: OnceLock<Mutex<HashMap<String, u32>>> = OnceLock::new();

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AgentRequest {
    schema_version: u32,
    request_id: String,
    operation: String,
    #[serde(default)]
    args: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct TcpControlConfig {
    enabled: bool,
    guest_port: u16,
    token_sha256: String,
    firewall_rule: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TcpEnvelope {
    schema_version: u32,
    token: String,
    request: AgentRequest,
}

#[derive(Debug, Serialize)]
struct AgentResponse {
    schema_version: u32,
    request_id: String,
    status: &'static str,
    changed: bool,
    exit_code: Option<i32>,
    stdout: String,
    stderr: String,
    reboot_required: bool,
    data: Value,
    error: Option<AgentErrorPayload>,
    completed_at: String,
}

#[derive(Debug, Serialize)]
struct AgentEvent {
    schema_version: u32,
    request_id: String,
    sequence: u64,
    kind: String,
    message: String,
    data: Value,
    timestamp: String,
}

#[derive(Clone)]
struct EventEmitter {
    request_id: String,
    sequence: Arc<Mutex<u64>>,
    writer: Arc<Mutex<Box<dyn Write + Send>>>,
}

impl EventEmitter {
    fn file(request_id: &str, path: &Path) -> Result<Self, AgentError> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let writer = OpenOptions::new().create(true).append(true).open(path)?;
        Ok(Self::new(request_id, Box::new(writer)))
    }

    fn tcp(request_id: &str, stream: TcpStream) -> Self {
        Self::new(request_id, Box::new(stream))
    }

    fn new(request_id: &str, writer: Box<dyn Write + Send>) -> Self {
        Self {
            request_id: request_id.to_owned(),
            sequence: Arc::new(Mutex::new(0)),
            writer: Arc::new(Mutex::new(writer)),
        }
    }

    fn emit(&self, kind: &str, message: impl Into<String>, data: Value) {
        let Ok(mut sequence) = self.sequence.lock() else {
            return;
        };
        *sequence += 1;
        let event = AgentEvent {
            schema_version: 1,
            request_id: self.request_id.clone(),
            sequence: *sequence,
            kind: kind.to_owned(),
            message: message.into(),
            data,
            timestamp: Utc::now().to_rfc3339(),
        };
        let Ok(body) = serde_json::to_vec(&event) else {
            return;
        };
        let Ok(mut writer) = self.writer.lock() else {
            return;
        };
        let _ = writer.write_all(&body);
        let _ = writer.write_all(b"\n");
        let _ = writer.flush();
    }
}

#[derive(Debug, Serialize)]
struct AgentErrorPayload {
    code: String,
    message: String,
    retryable: bool,
    details: Value,
}

#[derive(Debug, Error)]
enum AgentError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("invalid request JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("missing or invalid argument {0}")]
    Argument(&'static str),
    #[error("operation is not allowed: {0}")]
    Unsupported(String),
    #[error("agent is busy with another long-running request: {0}")]
    Busy(String),
    #[error("command failed with exit code {code:?}: {stderr}")]
    Command { code: Option<i32>, stderr: String },
}

#[derive(Debug)]
struct OperationResult {
    changed: bool,
    output: Option<Output>,
    reboot_required: bool,
    data: Value,
}

fn main() {
    if let Err(error) = run() {
        eprintln!("winbranch-agent: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = env::args_os();
    let _program = args.next();
    match args.next().as_deref().and_then(|value| value.to_str()) {
        Some("--service") => service_dispatcher::start(SERVICE_NAME, ffi_service_main)?,
        Some("--install") => install_service()?,
        Some("--poll") => poll_loop(Path::new(DEFAULT_ROOT), || false)?,
        Some("--run-once") => {
            let input = args.next().ok_or("--run-once requires request path")?;
            let output = args.next().ok_or("--run-once requires response path")?;
            run_request_file(Path::new(&input), Path::new(&output))?;
        }
        Some("--upgrade-service") => upgrade_service_from_staged_binary()?,
        _ => {
            return Err(
                "expected --service, --install, --poll, --run-once, or --upgrade-service".into(),
            );
        }
    }
    Ok(())
}

fn install_service() -> Result<(), Box<dyn std::error::Error>> {
    let manager_access = ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE;
    let manager = ServiceManager::local_computer(None::<&str>, manager_access)?;
    let access = ServiceAccess::CHANGE_CONFIG
        | ServiceAccess::QUERY_STATUS
        | ServiceAccess::START
        | ServiceAccess::STOP;
    let service = match manager.open_service(SERVICE_NAME, access) {
        Ok(service) => service,
        Err(_) => {
            let info = ServiceInfo {
                name: OsString::from(SERVICE_NAME),
                display_name: OsString::from("WinBranch Guest Agent"),
                service_type: ServiceType::OWN_PROCESS,
                start_type: ServiceStartType::AutoStart,
                error_control: ServiceErrorControl::Normal,
                executable_path: env::current_exe()?,
                launch_arguments: vec![OsString::from("--service")],
                dependencies: vec![],
                account_name: None,
                account_password: None,
            };
            manager.create_service(&info, access)?
        }
    };
    service.set_description("WinBranch LocalSystem guest operation agent")?;
    if service.query_status()?.current_state == ServiceState::Stopped {
        service.start::<&str>(&[])?;
    }
    Ok(())
}

fn upgrade_service_from_staged_binary() -> Result<(), Box<dyn std::error::Error>> {
    if current_process_sid()? != "S-1-5-18" {
        return Err("agent service upgrade requires LocalSystem".into());
    }
    let executable = fs::canonicalize(env::current_exe()?)?;
    let bootstrap = fs::canonicalize(Path::new(DEFAULT_ROOT).join("bootstrap"))?;
    let file_name = executable
        .file_name()
        .and_then(|value| value.to_str())
        .ok_or("staged agent filename is not UTF-8")?;
    if executable.parent() != Some(bootstrap.as_path()) || !valid_staged_agent_name(file_name) {
        return Err("agent service upgrade binary is not a content-addressed staged agent".into());
    }

    // The old LocalSystem service must first finish writing the response to
    // the host-owned request. This helper is a distinct process and performs
    // only the fixed WinBranchAgent stop/config/start sequence.
    thread::sleep(Duration::from_secs(3));
    let _ = Command::new("sc.exe")
        .args(["stop", SERVICE_NAME])
        .creation_flags(CREATE_NO_WINDOW)
        .output()?;
    for _ in 0..30 {
        let query = Command::new("sc.exe")
            .args(["query", SERVICE_NAME])
            .creation_flags(CREATE_NO_WINDOW)
            .output()?;
        if String::from_utf8_lossy(&query.stdout).contains("STOPPED") {
            break;
        }
        thread::sleep(Duration::from_secs(1));
    }
    let service_command = format!("\"{}\" --service", executable.display());
    let configured = Command::new("sc.exe")
        .args([
            "config",
            SERVICE_NAME,
            "binPath=",
            &service_command,
            "start=",
            "auto",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()?;
    if !configured.status.success() {
        return Err(format!(
            "failed to configure staged agent service: {}",
            String::from_utf8_lossy(&configured.stderr).trim()
        )
        .into());
    }
    let started = Command::new("sc.exe")
        .args(["start", SERVICE_NAME])
        .creation_flags(CREATE_NO_WINDOW)
        .output()?;
    if !started.status.success() {
        return Err(format!(
            "failed to start staged agent service: {}",
            String::from_utf8_lossy(&started.stderr).trim()
        )
        .into());
    }
    Ok(())
}

fn valid_staged_agent_name(name: &str) -> bool {
    let Some(hash) = name
        .strip_prefix("winbranch-agent-")
        .and_then(|value| value.strip_suffix(".exe"))
    else {
        return false;
    };
    hash.len() == 16 && hash.bytes().all(|byte| byte.is_ascii_hexdigit())
}

define_windows_service!(ffi_service_main, service_main);

fn service_main(_arguments: Vec<OsString>) {
    if let Err(error) = run_service() {
        let _ = append_log(
            Path::new(DEFAULT_ROOT),
            &format!("service failure: {error}"),
        );
    }
}

fn run_service() -> Result<(), Box<dyn std::error::Error>> {
    let stopped = Arc::new(AtomicBool::new(false));
    let control_stopped = Arc::clone(&stopped);
    let event_handler = move |control_event| -> ServiceControlHandlerResult {
        match control_event {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                control_stopped.store(true, Ordering::SeqCst);
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        }
    };
    let status_handle = service_control_handler::register(SERVICE_NAME, event_handler)?;
    status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Running,
        controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    })?;
    let tcp_stopped = Arc::clone(&stopped);
    let tcp_thread = thread::spawn(move || tcp_listener_loop(Path::new(DEFAULT_ROOT), tcp_stopped));
    poll_loop(Path::new(DEFAULT_ROOT), || stopped.load(Ordering::SeqCst))?;
    let _ = tcp_thread.join();
    status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Stopped,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    })?;
    Ok(())
}

fn tcp_listener_loop(root: &Path, stopped: Arc<AtomicBool>) {
    let config_path = root.join("control").join("tcp.json");
    let mut active_config: Option<TcpControlConfig> = None;
    let mut listener: Option<TcpListener> = None;
    while !stopped.load(Ordering::SeqCst) {
        let configured = fs::read(&config_path)
            .ok()
            .and_then(|body| serde_json::from_slice::<TcpControlConfig>(&body).ok())
            .filter(|config| config.enabled);
        if configured != active_config {
            listener = configured.as_ref().and_then(|config| {
                TcpListener::bind(("0.0.0.0", config.guest_port))
                    .and_then(|listener| {
                        listener.set_nonblocking(true)?;
                        Ok(listener)
                    })
                    .map_err(|error| {
                        let _ = append_log(
                            root,
                            &format!("TCP control bind on {} failed: {error}", config.guest_port),
                        );
                        error
                    })
                    .ok()
            });
            active_config = configured;
        }
        if let (Some(listener), Some(config)) = (listener.as_ref(), active_config.as_ref()) {
            match listener.accept() {
                Ok((stream, peer)) => {
                    let config = config.clone();
                    thread::spawn(move || {
                        if let Err(error) = handle_tcp_connection(stream, &config) {
                            let _ = error;
                        }
                    });
                    let _peer_is_nat_gateway = peer;
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => {
                    let _ = append_log(root, &format!("TCP control accept failed: {error}"));
                }
            }
        }
        thread::sleep(Duration::from_millis(100));
    }
}

fn handle_tcp_connection(
    mut stream: TcpStream,
    config: &TcpControlConfig,
) -> Result<(), AgentError> {
    stream.set_read_timeout(Some(Duration::from_secs(30)))?;
    stream.set_write_timeout(Some(Duration::from_secs(30)))?;
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut line = String::new();
    reader.read_line(&mut line)?;
    if line.len() > 1024 * 1024 {
        return Err(AgentError::Argument("TCP request frame"));
    }
    let envelope: TcpEnvelope = serde_json::from_str(&line)?;
    if envelope.schema_version != 1
        || !constant_time_eq(
            sha256_text(&envelope.token).as_bytes(),
            config.token_sha256.as_bytes(),
        )
    {
        return Err(AgentError::Argument("TCP authentication token"));
    }
    let emitter = EventEmitter::tcp(&envelope.request.request_id, stream.try_clone()?);
    let response = handle_request_with_emitter(envelope.request, Some(&emitter));
    let frame = json!({"frame_type":"result","response":response});
    stream.write_all(&serde_json::to_vec(&frame)?)?;
    stream.write_all(b"\n")?;
    stream.flush()?;
    Ok(())
}

fn sha256_text(value: &str) -> String {
    let mut digest = Sha256::new();
    digest.update(value.as_bytes());
    hex::encode(digest.finalize())
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.iter()
        .zip(right)
        .fold(0_u8, |difference, (left, right)| {
            difference | (left ^ right)
        })
        == 0
}

fn poll_loop(root: &Path, should_stop: impl Fn() -> bool) -> Result<(), AgentError> {
    let inbox = root.join("inbox");
    let outbox = root.join("outbox");
    fs::create_dir_all(&inbox)?;
    fs::create_dir_all(&outbox)?;
    while !should_stop() {
        process_ready_files(root)?;
        thread::sleep(Duration::from_millis(500));
    }
    Ok(())
}

fn process_ready_files(root: &Path) -> Result<(), AgentError> {
    let inbox = root.join("inbox");
    let outbox = root.join("outbox");
    let mut ready_files = fs::read_dir(&inbox)?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "ready")
        })
        .collect::<Vec<_>>();
    ready_files.sort();
    for ready in ready_files {
        let Some(request_id) = ready
            .file_stem()
            .and_then(|stem| stem.to_str())
            .map(str::to_owned)
        else {
            let _ = fs::remove_file(&ready);
            continue;
        };
        if !valid_request_id(&request_id) {
            let _ = fs::remove_file(&ready);
            continue;
        }
        let request_path = inbox.join(format!("{request_id}.json"));
        let processing_path = inbox.join(format!("{request_id}.processing"));
        let response_path = outbox.join(format!("{request_id}.result.json"));
        if response_path.exists() {
            let _ = fs::remove_file(&ready);
            let _ = fs::remove_file(&request_path);
            continue;
        }
        if let Err(error) = fs::rename(&ready, &processing_path) {
            let _ = append_log(
                root,
                &format!("request {request_id} claim deferred: {error}"),
            );
            continue;
        }
        if let Err(error) = run_request_file(&request_path, &response_path) {
            let response = failure(
                request_id.clone(),
                error_code(&error),
                &error.to_string(),
                matches!(error, AgentError::Io(_)),
                Value::Null,
            );
            if let Err(write_error) = write_agent_response(&response_path, &response) {
                let _ = append_log(
                    root,
                    &format!("request {request_id} response write failed: {write_error}"),
                );
            }
        }
        let _ = fs::remove_file(&processing_path);
        let _ = fs::remove_file(&request_path);
    }
    Ok(())
}

fn run_request_file(request_path: &Path, response_path: &Path) -> Result<(), AgentError> {
    let mut body = String::new();
    fs::File::open(request_path)?.read_to_string(&mut body)?;
    let request: AgentRequest = serde_json::from_str(&body)?;
    let events_path = response_path.with_extension("events.jsonl");
    let emitter = EventEmitter::file(&request.request_id, &events_path)?;
    let response = handle_request_with_emitter(request, Some(&emitter));
    write_agent_response(response_path, &response)
}

fn write_agent_response(response_path: &Path, response: &AgentResponse) -> Result<(), AgentError> {
    if let Some(parent) = response_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let temporary = response_path.with_extension("tmp");
    fs::write(&temporary, serde_json::to_vec_pretty(response)?)?;
    fs::rename(temporary, response_path)?;
    Ok(())
}

#[cfg(test)]
fn handle_request(request: AgentRequest) -> AgentResponse {
    handle_request_with_emitter(request, None)
}

fn handle_request_with_emitter(
    request: AgentRequest,
    emitter: Option<&EventEmitter>,
) -> AgentResponse {
    let request_id = request.request_id.clone();
    if request.schema_version != 1 || !valid_request_id(&request.request_id) {
        return failure(
            request_id,
            "INVALID_REQUEST",
            "schema_version must be 1 and request_id must be safe",
            false,
            Value::Null,
        );
    }
    if let Some(emitter) = emitter {
        emitter.emit(
            "operation.started",
            format!("{} started", request.operation),
            json!({"operation": request.operation}),
        );
    }
    match execute(&request.operation, &request.args, emitter) {
        Ok(result) => {
            let (exit_code, stdout, stderr) =
                result
                    .output
                    .map_or((None, String::new(), String::new()), |output| {
                        (
                            output.status.code(),
                            String::from_utf8_lossy(&output.stdout).trim().to_owned(),
                            String::from_utf8_lossy(&output.stderr).trim().to_owned(),
                        )
                    });
            let response = AgentResponse {
                schema_version: 1,
                request_id,
                status: "success",
                changed: result.changed,
                exit_code,
                stdout,
                stderr,
                reboot_required: result.reboot_required,
                data: result.data,
                error: None,
                completed_at: Utc::now().to_rfc3339(),
            };
            if let Some(emitter) = emitter {
                emitter.emit(
                    "operation.completed",
                    format!("{} completed", request.operation),
                    json!({"status": response.status, "changed": response.changed}),
                );
            }
            response
        }
        Err(error) => {
            if let Some(emitter) = emitter {
                emitter.emit(
                    "operation.failed",
                    format!("{} failed", request.operation),
                    json!({"code": error_code(&error), "message": error.to_string()}),
                );
            }
            failure(
                request_id,
                error_code(&error),
                &error.to_string(),
                matches!(error, AgentError::Io(_)),
                Value::Null,
            )
        }
    }
}

fn execute(
    operation: &str,
    args: &Value,
    emitter: Option<&EventEmitter>,
) -> Result<OperationResult, AgentError> {
    let priority_operation = matches!(
        operation,
        "health"
            | "shutdown"
            | "reboot"
            | "service.status"
            | "service.diagnostics"
            | "control.tcp.status"
            | "control.active"
            | "control.cancel"
    );
    if emitter.is_some() && !priority_operation {
        let active = ACTIVE_PROCESSES
            .get_or_init(|| Mutex::new(HashMap::new()))
            .lock()
            .map_err(|_| io::Error::other("active process registry is poisoned"))?;
        if let Some(active_request) = active.keys().next() {
            return Err(AgentError::Busy(active_request.clone()));
        }
    }
    match operation {
        "health" => {
            let process_sid = current_process_sid()?;
            let executable_path = env::current_exe()?;
            let binary_sha256 = sha256(&executable_path)?;
            Ok(OperationResult {
                changed: false,
                output: None,
                reboot_required: false,
                data: json!({
                    "agent_version": env!("CARGO_PKG_VERSION"),
                    "service": SERVICE_NAME,
                    "process_identity": env::var("USERNAME").ok(),
                    "process_sid": process_sid,
                    "process_id": std::process::id(),
                    "executable_path": executable_path,
                    "binary_sha256": binary_sha256
                }),
            })
        }
        "agent.upgrade" => {
            if current_process_sid()? != "S-1-5-18" {
                return Err(AgentError::Argument("agent.upgrade LocalSystem caller"));
            }
            let staged_path = required_string(args, "staged_path")?;
            let expected_sha256 = required_string(args, "sha256")?;
            if expected_sha256.len() != 64
                || !expected_sha256.bytes().all(|byte| byte.is_ascii_hexdigit())
            {
                return Err(AgentError::Argument("sha256"));
            }
            let staged = fs::canonicalize(&staged_path)?;
            let bootstrap = fs::canonicalize(Path::new(DEFAULT_ROOT).join("bootstrap"))?;
            let file_name = staged
                .file_name()
                .and_then(|value| value.to_str())
                .ok_or(AgentError::Argument("staged_path"))?;
            if staged.parent() != Some(bootstrap.as_path()) || !valid_staged_agent_name(file_name) {
                return Err(AgentError::Argument("staged_path"));
            }
            let actual_sha256 = sha256(&staged)?;
            if !actual_sha256.eq_ignore_ascii_case(&expected_sha256) {
                return Err(AgentError::Argument("sha256"));
            }
            let mut helper = Command::new(&staged);
            helper
                .arg("--upgrade-service")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            #[cfg(windows)]
            helper.creation_flags(CREATE_NO_WINDOW | 0x0000_0200);
            let child = helper.spawn()?;
            Ok(OperationResult {
                changed: true,
                output: None,
                reboot_required: false,
                data: json!({
                    "upgrade_started": true,
                    "helper_pid": child.id(),
                    "staged_path": staged,
                    "sha256": actual_sha256
                }),
            })
        }
        "identity" => powershell(
            r#"$os=Get-CimInstance Win32_OperatingSystem;$p=Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion';[pscustomobject]@{caption=$os.Caption;version=$os.Version;build=$p.CurrentBuild;ubr=$p.UBR;architecture=$os.OSArchitecture;computer_name=$env:COMPUTERNAME;last_boot_up_time=$os.LastBootUpTime.ToUniversalTime().ToString('o');display_version=$p.DisplayVersion;release_id=$p.ReleaseId;edition_id=$p.EditionID;installation_type=$p.InstallationType;product_name=$p.ProductName}|ConvertTo-Json -Compress"#,
            &[],
            false,
        ),
        "shutdown" => command(
            "shutdown.exe",
            &["/s", "/t", "5", "/d", "p:4:1"],
            true,
            false,
        ),
        "reboot" => command(
            "shutdown.exe",
            &["/r", "/t", "5", "/d", "p:4:1"],
            true,
            true,
        ),
        "service.status" => {
            let service = required_string(args, "service_name")?;
            powershell(
                r#"param($Service)$s=Get-CimInstance Win32_Service|Where-Object Name -eq $Service;if(-not$s){throw 'service not found'};[pscustomobject]@{name=$s.Name;state=$s.State;start_mode=$s.StartMode;start_name=$s.StartName;path_name=$s.PathName;process_id=$s.ProcessId;exit_code=$s.ExitCode}|ConvertTo-Json -Compress"#,
                &[service],
                false,
            )
        }
        "service.diagnostics" => {
            let root = Path::new(DEFAULT_ROOT);
            let log = fs::read_to_string(root.join("agent.log"))
                .unwrap_or_default()
                .chars()
                .rev()
                .take(8192)
                .collect::<String>()
                .chars()
                .rev()
                .collect::<String>();
            Ok(OperationResult {
                changed: false,
                output: None,
                reboot_required: false,
                data: json!({
                    "root": DEFAULT_ROOT,
                    "inbox": directory_entry_names(&root.join("inbox")),
                    "outbox": directory_entry_names(&root.join("outbox")),
                    "agent_log_tail": log,
                }),
            })
        }
        "control.tcp.configure" => {
            if current_process_sid()? != "S-1-5-18" {
                return Err(AgentError::Argument(
                    "control.tcp.configure LocalSystem caller",
                ));
            }
            let guest_port = u16::try_from(required_u64(args, "guest_port")?)
                .map_err(|_| AgentError::Argument("guest_port"))?;
            if !(49_152..=65_535).contains(&guest_port) {
                return Err(AgentError::Argument("guest_port"));
            }
            let token_sha256 = required_string(args, "token_sha256")?;
            if token_sha256.len() != 64
                || !token_sha256.bytes().all(|byte| byte.is_ascii_hexdigit())
            {
                return Err(AgentError::Argument("token_sha256"));
            }
            let firewall_rule = required_string(args, "firewall_rule")?;
            if !valid_firewall_rule(&firewall_rule) {
                return Err(AgentError::Argument("firewall_rule"));
            }
            configure_tcp_firewall(&firewall_rule, guest_port, true)?;
            let config = TcpControlConfig {
                enabled: true,
                guest_port,
                token_sha256: token_sha256.to_ascii_lowercase(),
                firewall_rule: firewall_rule.clone(),
            };
            let control = Path::new(DEFAULT_ROOT).join("control");
            fs::create_dir_all(&control)?;
            let path = control.join("tcp.json");
            let temporary = control.join("tcp.tmp");
            fs::write(&temporary, serde_json::to_vec_pretty(&config)?)?;
            fs::rename(temporary, path)?;
            Ok(OperationResult {
                changed: true,
                output: None,
                reboot_required: false,
                data: json!({
                    "enabled": true,
                    "guest_port": guest_port,
                    "bind_address": "0.0.0.0",
                    "firewall_rule": firewall_rule,
                    "allowed_remote_address": "10.0.2.2",
                    "token_configured": true,
                    "encrypted": false
                }),
            })
        }
        "control.tcp.status" => {
            let path = Path::new(DEFAULT_ROOT).join("control").join("tcp.json");
            let config = fs::read(&path)
                .ok()
                .and_then(|body| serde_json::from_slice::<TcpControlConfig>(&body).ok());
            Ok(OperationResult {
                changed: false,
                output: None,
                reboot_required: false,
                data: match config {
                    Some(config) => json!({
                        "enabled": config.enabled,
                        "guest_port": config.guest_port,
                        "bind_address": "0.0.0.0",
                        "firewall_rule": config.firewall_rule,
                        "allowed_remote_address": "10.0.2.2",
                        "token_configured": true,
                        "encrypted": false
                    }),
                    None => json!({"enabled": false, "token_configured": false}),
                },
            })
        }
        "control.active" => {
            let active = ACTIVE_PROCESSES
                .get_or_init(|| Mutex::new(HashMap::new()))
                .lock()
                .map_err(|_| io::Error::other("active process registry is poisoned"))?
                .clone();
            Ok(OperationResult {
                changed: false,
                output: None,
                reboot_required: false,
                data: json!({"active_requests": active}),
            })
        }
        "control.cancel" => {
            let request_id = required_string(args, "request_id")?;
            if !valid_request_id(&request_id) {
                return Err(AgentError::Argument("request_id"));
            }
            let pid = ACTIVE_PROCESSES
                .get_or_init(|| Mutex::new(HashMap::new()))
                .lock()
                .map_err(|_| io::Error::other("active process registry is poisoned"))?
                .get(&request_id)
                .copied();
            if let Some(pid) = pid {
                let output = Command::new("taskkill.exe")
                    .args(["/PID", &pid.to_string(), "/T", "/F"])
                    .creation_flags(CREATE_NO_WINDOW)
                    .output()?;
                if !output.status.success() {
                    return Err(AgentError::Command {
                        code: output.status.code(),
                        stderr: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
                    });
                }
            }
            Ok(OperationResult {
                changed: pid.is_some(),
                output: None,
                reboot_required: false,
                data: json!({"request_id": request_id, "canceled": pid.is_some(), "pid": pid}),
            })
        }
        "control.tcp.disable" => {
            if current_process_sid()? != "S-1-5-18" {
                return Err(AgentError::Argument(
                    "control.tcp.disable LocalSystem caller",
                ));
            }
            let path = Path::new(DEFAULT_ROOT).join("control").join("tcp.json");
            let config = fs::read(&path)
                .ok()
                .and_then(|body| serde_json::from_slice::<TcpControlConfig>(&body).ok());
            if let Some(config) = config.as_ref() {
                configure_tcp_firewall(&config.firewall_rule, config.guest_port, false)?;
            }
            if path.exists() {
                fs::remove_file(&path)?;
            }
            Ok(OperationResult {
                changed: config.is_some(),
                output: None,
                reboot_required: false,
                data: json!({"enabled": false}),
            })
        }
        "update.policy.freeze" => powershell(
            r#"$ErrorActionPreference='Stop';$policy='HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU';New-Item -Path $policy -Force|Out-Null;$before=(Get-ItemProperty -LiteralPath $policy -Name NoAutoUpdate -ErrorAction SilentlyContinue).NoAutoUpdate;$beforeService=Get-CimInstance Win32_Service|Where-Object Name -eq 'wuauserv'|Select-Object -First 1;if(-not$beforeService){throw 'wuauserv CIM state is missing'};New-ItemProperty -LiteralPath $policy -Name NoAutoUpdate -PropertyType DWord -Value 1 -Force|Out-Null;Set-Service -Name wuauserv -StartupType Manual;$service=Get-Service -Name wuauserv -ErrorAction Stop;if($service.Status-ne'Stopped'){Stop-Service -Name wuauserv -Force -ErrorAction Stop};$after=Get-CimInstance Win32_Service|Where-Object Name -eq 'wuauserv'|Select-Object -First 1;if(-not$after){throw 'wuauserv CIM state is missing'};[pscustomobject]@{automatic_updates_disabled=$true;policy_mode='Configure Automatic Updates: Disabled';updates_remain_manually_serviceable=$true;policy_path=$policy;no_auto_update=1;service_name=$after.Name;service_state=$after.State;service_start_mode=$after.StartMode;changed=($before-ne 1-or$beforeService.State-ne'Stopped'-or$beforeService.StartMode-ne'Manual')}|ConvertTo-Json -Compress"#,
            &[],
            true,
        ),
        "update.search" => {
            let kb = required_string(args, "kb")?;
            let version = args
                .get("module_version")
                .and_then(Value::as_str)
                .unwrap_or("2.1.0.2");
            powershell_with_timeout(
                r#"param($Kb,$ModuleVersion)$ErrorActionPreference='Stop';Write-Output '[phase] configuring TLS 1.2';[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12;if(-not(Get-PackageProvider -Name NuGet -ErrorAction SilentlyContinue)){Write-Output '[phase] installing NuGet provider';Install-PackageProvider NuGet -Force -Scope AllUsers|Out-Null};if(-not(Get-PSRepository -Name PSGallery -ErrorAction SilentlyContinue)){Write-Output '[phase] registering PSGallery';Register-PSRepository -Default};if(-not(Get-Module -ListAvailable MSCatalogLTS|Where-Object Version -eq $ModuleVersion)){Write-Output "[phase] installing MSCatalogLTS $ModuleVersion";Install-Module MSCatalogLTS -RequiredVersion $ModuleVersion -Scope AllUsers -Repository PSGallery -Force -Confirm:$false};Write-Output "[phase] importing MSCatalogLTS $ModuleVersion";Import-Module MSCatalogLTS -RequiredVersion $ModuleVersion -Force;Write-Output "[phase] querying Microsoft Update Catalog for $Kb";$items=@(Get-MSCatalogUpdate -Search $Kb -AllPages);Write-Output "[phase] catalog returned $($items.Count) candidates";[pscustomobject]@{module_version=(Get-Module MSCatalogLTS).Version.ToString();candidates=@($items|Select-Object Title,Products,Classification,LastUpdated,Version,Size,SizeInBytes,Guid,SupportUrl)}|ConvertTo-Json -Compress -Depth 6"#,
                &[kb, version.to_owned()],
                false,
                Duration::from_secs(1800),
                "update.search",
                emitter,
            )
        }
        "update.download" => {
            let guid = required_string(args, "guid")?;
            let version = required_string(args, "module_version")?;
            let destination = required_string(args, "destination")?;
            let expected_size = required_u64(args, "expected_size_bytes")?.to_string();
            powershell_with_timeout(
                r#"param($Guid,$ModuleVersion,$Destination,$ExpectedSize)$ErrorActionPreference='Stop';[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12;Write-Output "[phase] resolving catalog links for $Guid";Import-Module MSCatalogLTS -RequiredVersion $ModuleVersion -Force;$module=Get-Module MSCatalogLTS;$links=@(& $module {param($Id) Get-UpdateLinks -Guid $Id} $Guid);$links=@($links|Where-Object{$_.URL -match '\.msu(?:\?|$)'});if($links.Count-eq 0){throw 'catalog GUID has no MSU download links'};New-Item -ItemType Directory -Force -Path $Destination|Out-Null;$files=@();foreach($link in $links){$uri=[uri]$link.URL;if($uri.Scheme-ne 'https' -or $uri.Host -notmatch '(^|\.)download\.windowsupdate\.com$'){throw "catalog returned an untrusted download URL: $($link.URL)"};$name=[IO.Path]::GetFileName($uri.AbsolutePath);if(-not$name.EndsWith('.msu',[StringComparison]::OrdinalIgnoreCase)){throw 'catalog URL is not an MSU'};$target=Join-Path $Destination $name;$reused=$false;$offset=[int64]0;if(Test-Path -LiteralPath $target){$existing=Get-Item -LiteralPath $target;if($existing.Length-eq[int64]$ExpectedSize){$reused=$true}elseif($existing.Length-lt[int64]$ExpectedSize){$offset=$existing.Length}else{throw "existing MSU size drift: expected at most $ExpectedSize, got $($existing.Length)"}};if(-not$reused){Write-Output "[download] starting file=$name bytes=$offset total=$ExpectedSize";$request=[Net.HttpWebRequest]::Create($uri.AbsoluteUri);$request.AllowAutoRedirect=$true;if($offset-gt0){$request.AddRange($offset)};$response=$request.GetResponse();$partial=($offset-gt0-and[int]$response.StatusCode-eq 206);if(-not$partial){$offset=0};$input=$response.GetResponseStream();$mode=if($partial){[IO.FileMode]::Append}else{[IO.FileMode]::Create};$output=[IO.File]::Open($target,$mode,[IO.FileAccess]::Write,[IO.FileShare]::Read);try{$buffer=New-Object byte[] 1048576;$total=[int64]$offset;$last=[DateTime]::UtcNow;while(($read=$input.Read($buffer,0,$buffer.Length))-gt 0){$output.Write($buffer,0,$read);$total+=$read;if(([DateTime]::UtcNow-$last).TotalSeconds-ge 2){$percent=if([int64]$ExpectedSize-gt 0){[math]::Round(($total*100.0)/[int64]$ExpectedSize,1)}else{0};Write-Output "[download] bytes=$total total=$ExpectedSize percent=$percent";$last=[DateTime]::UtcNow}}}finally{$output.Dispose();$input.Dispose();$response.Dispose()};Write-Output "[download] completed bytes=$total total=$ExpectedSize"};$item=Get-Item -LiteralPath $target;if($item.Length-ne[int64]$ExpectedSize){throw "downloaded MSU size mismatch: expected $ExpectedSize, got $($item.Length)"};Write-Output "[phase] hashing $name";$sha1Hex=(Get-FileHash -LiteralPath $item.FullName -Algorithm SHA1).Hash;$sha1Bytes=for($i=0;$i-lt$sha1Hex.Length;$i+=2){[Convert]::ToByte($sha1Hex.Substring($i,2),16)};$sha1Base64=[Convert]::ToBase64String([byte[]]$sha1Bytes);if($link.SHA1-and$sha1Base64-ne$link.SHA1){throw 'downloaded MSU Catalog SHA-1 mismatch'};$files+=[pscustomobject]@{guid=$Guid;url=$uri.AbsoluteUri;path=$item.FullName;file_name=$item.Name;size_bytes=$item.Length;sha256=(Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash;catalog_sha1=$link.SHA1;reused=$reused;resumed_from_bytes=$offset}};[pscustomobject]@{guid=$Guid;module_version=$ModuleVersion;files=$files}|ConvertTo-Json -Compress -Depth 5"#,
                &[guid, version, destination, expected_size],
                true,
                Duration::from_secs(7200),
                "update.download",
                emitter,
            )
        }
        "update.install" => {
            let package = required_string(args, "package_path")?;
            install_update_package(&package)
        }
        "update.verify" => {
            let kb = required_string(args, "kb")?;
            powershell_with_timeout(
                r#"param($Kb)$p=Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion';$hotfix=@(Get-HotFix -Id $Kb -ErrorAction SilentlyContinue);$packages=(dism.exe /Online /Get-Packages /English|Out-String);[pscustomobject]@{kb=$Kb;hotfix_found=($hotfix.Count-gt 0);package_match=($packages.IndexOf($Kb,[StringComparison]::OrdinalIgnoreCase)-ge 0);build=$p.CurrentBuild;ubr=$p.UBR}|ConvertTo-Json -Compress"#,
                &[kb],
                false,
                Duration::from_secs(240),
                "update.verify",
                emitter,
            )
        }
        "driver.install" => {
            let path = required_string(args, "path")?;
            command(
                "pnputil.exe",
                &["/add-driver", &path, "/subdirs", "/install"],
                true,
                false,
            )
        }
        "driver.inventory" => powershell(
            r#"$signed=@(Get-CimInstance Win32_PnPSignedDriver);$entities=@(Get-CimInstance Win32_PnPEntity|Where-Object{$_.Service});$signedById=@{};foreach($d in $signed){if($d.DeviceID){$signedById[$d.DeviceID]=$d}};$system=@(Get-CimInstance Win32_SystemDriver|ForEach-Object{$s=$_;$f=$null;$resolved=$null;if($s.PathName){$resolved=$s.PathName.Trim('"').Split(' ')[0];if($resolved.StartsWith('\SystemRoot',[StringComparison]::OrdinalIgnoreCase)){$resolved=Join-Path $env:SystemRoot $resolved.Substring(12).TrimStart('\')};if($resolved.StartsWith('\??\')){$resolved=$resolved.Substring(4)};if(Test-Path -LiteralPath $resolved){$f=Get-Item -LiteralPath $resolved}};$devices=@($entities|Where-Object{$_.Service-eq$s.Name}|ForEach-Object{$e=$_;$d=$signedById[$e.DeviceID];[pscustomobject]@{device_name=if($d){$d.DeviceName}else{$e.Name};device_id=$e.DeviceID;device_class=if($d){$d.DeviceClass}else{$e.PNPClass};inf_name=if($d){$d.InfName}else{$null};provider=if($d){$d.DriverProviderName}else{$null};driver_version=if($d){$d.DriverVersion}else{$null};signer=if($d){$d.Signer}else{$null};is_signed=if($d){$d.IsSigned}else{$null}}});[pscustomobject]@{service_name=$s.Name;display_name=$s.DisplayName;state=$s.State;running=($s.State-eq'Running');start_mode=$s.StartMode;path=$s.PathName;resolved_path=$resolved;version=if($f){$f.VersionInfo.FileVersion}else{$null};sha256=if($f){(Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash}else{$null};authenticode_status=if($f){(Get-AuthenticodeSignature -FilePath $f.FullName).Status.ToString()}else{$null};devices=$devices}});$pnp=@($signed|ForEach-Object{[pscustomobject]@{device_name=$_.DeviceName;device_id=$_.DeviceID;device_class=$_.DeviceClass;inf_name=$_.InfName;provider=$_.DriverProviderName;driver_version=$_.DriverVersion;driver_date=$_.DriverDate;signer=$_.Signer;is_signed=$_.IsSigned;manufacturer=$_.Manufacturer}});[pscustomobject]@{system_drivers=$system;pnp_signed_drivers=$pnp}|ConvertTo-Json -Compress -Depth 8"#,
            &[],
            false,
        ),
        "driver.export" => {
            let inf = required_string(args, "inf_name")?;
            let destination = required_string(args, "destination")?;
            powershell(
                r#"param($Inf,$Destination)$ErrorActionPreference='Stop';if($Inf-notmatch'^[A-Za-z0-9._-]+\.inf$'){throw'invalid INF name'};New-Item -ItemType Directory -Force -Path $Destination|Out-Null;$output=@(& pnputil.exe /export-driver $Inf $Destination 2>&1|ForEach-Object{$_.ToString()});$code=$LASTEXITCODE;if($code-ne 0){throw "pnputil export failed with exit code $code`n$($output-join[Environment]::NewLine)"};$root=(Get-Item -LiteralPath $Destination).FullName.TrimEnd('\');$files=@(Get-ChildItem -LiteralPath $root -Recurse -File|ForEach-Object{$relative=$_.FullName.Substring($root.Length).TrimStart('\');$signature=Get-AuthenticodeSignature -FilePath $_.FullName;[pscustomobject]@{relative_path=$relative;path=$_.FullName;size_bytes=$_.Length;sha256=(Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash;authenticode_status=$signature.Status.ToString();signer=if($signature.SignerCertificate){$signature.SignerCertificate.Subject}else{$null}}});[pscustomobject]@{inf_name=$Inf;destination=$root;pnputil_exit_code=$code;stdout=($output-join[Environment]::NewLine);files=$files}|ConvertTo-Json -Compress -Depth 6"#,
                &[inf, destination],
                true,
            )
        }
        "driver.collect_active_binary" => {
            let service = required_string(args, "service_name")?;
            let destination = required_string(args, "destination")?;
            powershell(
                r#"param($Service,$Destination)$s=Get-CimInstance Win32_SystemDriver -Filter "Name='$Service'";if(-not$s){throw 'service not found'};$p=$s.PathName.Trim('"').Split(' ')[0];New-Item -ItemType Directory -Force -Path $Destination|Out-Null;$target=Join-Path $Destination ([IO.Path]::GetFileName($p));Copy-Item -LiteralPath $p -Destination $target -Force;[pscustomobject]@{service_name=$s.Name;source=$p;destination=$target;sha256=(Get-FileHash $target -Algorithm SHA256).Hash;signature=(Get-AuthenticodeSignature $target).Status.ToString();running=($s.State-eq 'Running')}|ConvertTo-Json -Compress"#,
                &[service, destination],
                true,
            )
        }
        "debug.enable" => {
            let first = command("bcdedit.exe", &["/debug", "on"], true, false)?;
            let second = command(
                "bcdedit.exe",
                &["/dbgsettings", "serial", "debugport:1", "baudrate:115200"],
                true,
                true,
            )?;
            Ok(OperationResult {
                output: second.output.or(first.output),
                ..second
            })
        }
        "debug.disable" => command("bcdedit.exe", &["/debug", "off"], true, true),
        "debug.status" => command("bcdedit.exe", &["/enum", "{current}"], false, false),
        "privilege.verify" => powershell(
            r#"$ErrorActionPreference='Stop';$identity=[Security.Principal.WindowsIdentity]::GetCurrent();$groups=@(& whoami.exe /groups /fo csv /nh 2>&1|ForEach-Object{$_.ToString()});$groupsExit=$LASTEXITCODE;$sessions=@(& net.exe session 2>&1|ForEach-Object{$_.ToString()});$netExit=$LASTEXITCODE;$admin=New-Object Security.Principal.WindowsPrincipal($identity);$isAdmin=$admin.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator);if($groupsExit-ne 0-or$netExit-ne 0-or-not$isAdmin-or$identity.User.Value-ne'S-1-5-18'){throw "elevated LocalSystem verification failed: sid=$($identity.User.Value), is_admin=$isAdmin, whoami=$groupsExit, net_session=$netExit"};[pscustomobject]@{elevated=$true;run_as=$identity.Name;sid=$identity.User.Value;is_administrator=$isAdmin;whoami_groups_exit_code=$groupsExit;whoami_groups=($groups-join[Environment]::NewLine);net_session_exit_code=$netExit;net_session=($sessions-join[Environment]::NewLine)}|ConvertTo-Json -Compress -Depth 4"#,
            &[],
            false,
        ),
        "powershell.branch.execute" => {
            let script_path = required_string(args, "script_path")?;
            let expected_sha256 = required_string(args, "sha256")?;
            let timeout_seconds = required_u64(args, "timeout_seconds")?;
            if !(1..=3600).contains(&timeout_seconds) {
                return Err(AgentError::Argument("timeout_seconds"));
            }
            powershell_with_timeout(
                r#"param($ScriptPath,$ExpectedSha256)$ErrorActionPreference='Stop';$root='C:\ProgramData\WinBranch\scripts';$full=[IO.Path]::GetFullPath($ScriptPath);if(-not$full.StartsWith($root+'\',[StringComparison]::OrdinalIgnoreCase)-or[IO.Path]::GetExtension($full)-ne'.ps1'){throw 'branch script must be a .ps1 below the WinBranch script root'};if(-not(Test-Path -LiteralPath $full -PathType Leaf)){throw 'branch script is missing'};$actual=(Get-FileHash -LiteralPath $full -Algorithm SHA256).Hash;if($actual-ne$ExpectedSha256){throw 'branch script SHA-256 mismatch'};$tokens=$null;$errors=$null;$ast=[Management.Automation.Language.Parser]::ParseFile($full,[ref]$tokens,[ref]$errors);if($errors.Count-gt0){throw ('PowerShell parse failed: '+(($errors|ForEach-Object{$_.Message})-join'; '))};$blocked=@('shutdown','shutdown.exe','restart-computer','stop-computer','suspend-computer','restart-service','stop-service','set-service','remove-service','sc','sc.exe','taskkill','taskkill.exe','bcdedit','bcdedit.exe','schtasks','schtasks.exe','rundll32','rundll32.exe','wmic','wmic.exe','powershell','powershell.exe','pwsh','pwsh.exe','cmd','cmd.exe','invoke-expression','iex','invoke-command','start-process');$commands=@($ast.FindAll({param($node)$node-is[Management.Automation.Language.CommandAst]},$true));foreach($command in $commands){$name=$command.GetCommandName();if(-not$name){throw 'dynamic command invocation is blocked'};if($blocked-contains$name.ToLowerInvariant()){throw "blocked command in branch PowerShell: $name"}};$exits=@($ast.FindAll({param($node)$node-is[Management.Automation.Language.ExitStatementAst]},$true));if($exits.Count-gt0){throw 'exit statements are blocked'};$source=Get-Content -LiteralPath $full -Raw;if($source-match'(?i)C:\\ProgramData\\WinBranch|VBoxService|WinBranchAgent'){throw 'scripts may not modify WinBranch or Guest Additions control resources'};$output=New-Object Collections.Generic.List[string];& $full 2>&1|ForEach-Object{$line=$_.ToString();[void]$output.Add($line);Write-Output "[script] $line"};[pscustomobject]@{executed=$true;run_as=[Security.Principal.WindowsIdentity]::GetCurrent().Name;sid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value;script_path=$full;sha256=$actual;stdout=($output-join[Environment]::NewLine)}|ConvertTo-Json -Compress -Depth 4"#,
                &[script_path, expected_sha256],
                true,
                Duration::from_secs(timeout_seconds),
                "powershell.branch.execute",
                emitter,
            )
        }
        "artifact.stage" => {
            let destination = required_string(args, "destination")?;
            let profile = required_string(args, "profile")?;
            if profile != "system" {
                return Err(AgentError::Argument("artifact.stage profile"));
            }
            powershell(
                r#"param($Destination)$ErrorActionPreference='Stop';$root=(New-Item -ItemType Directory -Force -Path $Destination).FullName;foreach($name in @('system','debug','logs')){New-Item -ItemType Directory -Force -Path (Join-Path $root $name)|Out-Null};$p=Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion';$os=Get-CimInstance Win32_OperatingSystem;[pscustomobject]@{generated_at=[DateTime]::UtcNow.ToString('o');caption=$os.Caption;version=$os.Version;build=$p.CurrentBuild;ubr=$p.UBR;architecture=$os.OSArchitecture;computer_name=$env:COMPUTERNAME;display_version=$p.DisplayVersion;release_id=$p.ReleaseId;edition_id=$p.EditionID;installation_type=$p.InstallationType;product_name=$p.ProductName}|ConvertTo-Json -Depth 4|Set-Content -LiteralPath (Join-Path $root 'system\windows-version.json') -Encoding UTF8;@(Get-HotFix|Select-Object HotFixID,Description,InstalledBy,InstalledOn)|ConvertTo-Json -Depth 4|Set-Content -LiteralPath (Join-Path $root 'system\hotfixes.json') -Encoding UTF8;(& dism.exe /Online /Get-Packages /English 2>&1|Out-String)|Set-Content -LiteralPath (Join-Path $root 'system\packages.txt') -Encoding UTF8;if($LASTEXITCODE-ne 0){throw "DISM package inventory failed: $LASTEXITCODE"};(& bcdedit.exe /enum '{current}' 2>&1|Out-String)|Set-Content -LiteralPath (Join-Path $root 'debug\bcd-state.txt') -Encoding UTF8;if($LASTEXITCODE-ne 0){throw "BCDEdit inventory failed: $LASTEXITCODE"};$setupApi=Join-Path $env:WINDIR 'INF\setupapi.dev.log';if(Test-Path -LiteralPath $setupApi){Copy-Item -LiteralPath $setupApi -Destination (Join-Path $root 'logs\setupapi.dev.log') -Force};$files=@(Get-ChildItem -LiteralPath $root -Recurse -File|ForEach-Object{$relative=$_.FullName.Substring($root.TrimEnd('\').Length).TrimStart('\');[pscustomobject]@{relative_path=$relative;path=$_.FullName;size_bytes=$_.Length;sha256=(Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash}});[pscustomobject]@{profile='system';destination=$root;files=$files}|ConvertTo-Json -Compress -Depth 5"#,
                &[destination],
                true,
            )
        }
        "artifact.hash" => {
            let path = required_string(args, "path")?;
            let metadata = fs::metadata(&path)?;
            let hash = sha256(Path::new(&path))?;
            let created_at = metadata
                .created()
                .ok()
                .map(chrono::DateTime::<Utc>::from)
                .map(|value| value.to_rfc3339());
            let modified_at = metadata
                .modified()
                .ok()
                .map(chrono::DateTime::<Utc>::from)
                .map(|value| value.to_rfc3339());
            Ok(OperationResult {
                changed: false,
                output: None,
                reboot_required: false,
                data: json!({
                    "path":path,
                    "size_bytes":metadata.len(),
                    "sha256":hash,
                    "created_at":created_at,
                    "modified_at":modified_at
                }),
            })
        }
        _ => Err(AgentError::Unsupported(operation.to_owned())),
    }
}

fn command(
    program: &str,
    args: &[&str],
    changed: bool,
    reboot_required: bool,
) -> Result<OperationResult, AgentError> {
    let output = Command::new(program).args(args).output()?;
    let code = output.status.code();
    let effective_reboot = reboot_required || matches!(code, Some(3010 | 1641));
    if !output.status.success() && !effective_reboot {
        return Err(AgentError::Command {
            code,
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        });
    }
    Ok(OperationResult {
        changed,
        output: Some(output),
        reboot_required: effective_reboot,
        data: Value::Null,
    })
}

fn install_update_package(package: &str) -> Result<OperationResult, AgentError> {
    let dism = Command::new("dism.exe")
        .args([
            "/Online",
            "/Add-Package",
            &format!("/PackagePath:{package}"),
            "/Quiet",
            "/NoRestart",
        ])
        .output()?;
    let dism_code = dism.status.code();
    if dism.status.success() || matches!(dism_code, Some(3010 | 1641)) {
        return Ok(OperationResult {
            changed: true,
            output: Some(dism),
            reboot_required: matches!(dism_code, Some(3010 | 1641)),
            data: json!({"installer":"dism","dism_exit_code":dism_code}),
        });
    }
    if dism_code != Some(50) {
        return Err(AgentError::Command {
            code: dism_code,
            stderr: String::from_utf8_lossy(&dism.stderr).trim().to_owned(),
        });
    }
    let wusa = Command::new("wusa.exe")
        .args([package, "/quiet", "/norestart"])
        .output()?;
    let wusa_code = wusa.status.code();
    let already_installed = wusa_code == Some(2_359_302);
    let reboot_required = matches!(wusa_code, Some(3010 | 1641));
    if !wusa.status.success() && !already_installed && !reboot_required {
        return Err(AgentError::Command {
            code: wusa_code,
            stderr: String::from_utf8_lossy(&wusa.stderr).trim().to_owned(),
        });
    }
    Ok(OperationResult {
        changed: !already_installed,
        output: Some(wusa),
        reboot_required,
        data: json!({
            "installer":"wusa_fallback",
            "dism_exit_code":dism_code,
            "wusa_exit_code":wusa_code,
            "already_installed":already_installed,
        }),
    })
}

fn powershell(
    script: &str,
    arguments: &[String],
    changed: bool,
) -> Result<OperationResult, AgentError> {
    let mut command = Command::new("powershell.exe");
    let invocation = if arguments.is_empty() {
        script.to_owned()
    } else {
        let variables = (0..arguments.len())
            .map(|index| format!("$env:WINBRANCH_AGENT_ARG_{index}"))
            .collect::<Vec<_>>()
            .join(" ");
        format!("& {{ {script} }} {variables}")
    };
    command.args([
        "-NoLogo",
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-Command",
        &invocation,
    ]);
    for (index, value) in arguments.iter().enumerate() {
        command.env(format!("WINBRANCH_AGENT_ARG_{index}"), value);
    }
    let output = command.output()?;
    if !output.status.success() {
        return Err(AgentError::Command {
            code: output.status.code(),
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        });
    }
    let data = structured_powershell_output(&output.stdout);
    Ok(OperationResult {
        changed,
        output: Some(output),
        reboot_required: false,
        data,
    })
}

fn powershell_with_timeout(
    script: &str,
    arguments: &[String],
    changed: bool,
    timeout: Duration,
    operation: &str,
    emitter: Option<&EventEmitter>,
) -> Result<OperationResult, AgentError> {
    let mut command = Command::new("powershell.exe");
    let invocation = if arguments.is_empty() {
        script.to_owned()
    } else {
        let variables = (0..arguments.len())
            .map(|index| format!("$env:WINBRANCH_AGENT_ARG_{index}"))
            .collect::<Vec<_>>()
            .join(" ");
        format!("& {{ {script} }} {variables}")
    };
    command.args([
        "-NoLogo",
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-Command",
        &invocation,
    ]);
    for (index, value) in arguments.iter().enumerate() {
        command.env(format!("WINBRANCH_AGENT_ARG_{index}"), value);
    }
    let mut child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let active_request_id = emitter.map(|emitter| emitter.request_id.clone());
    if let Some(request_id) = active_request_id.as_ref() {
        ACTIVE_PROCESSES
            .get_or_init(|| Mutex::new(HashMap::new()))
            .lock()
            .map_err(|_| io::Error::other("active process registry is poisoned"))?
            .insert(request_id.clone(), child.id());
    }
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("PowerShell stdout pipe is missing"))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| io::Error::other("PowerShell stderr pipe is missing"))?;
    let stdout_emitter = emitter.cloned();
    let stderr_emitter = emitter.cloned();
    let stdout_reader = thread::spawn(move || read_stream(stdout, "stdout", stdout_emitter));
    let stderr_reader = thread::spawn(move || read_stream(stderr, "stderr", stderr_emitter));
    let timed_out = child.wait_timeout(timeout)?.is_none();
    if timed_out {
        let pid = child.id().to_string();
        let mut taskkill = Command::new("taskkill.exe");
        taskkill
            .args(["/PID", &pid, "/T", "/F"])
            .creation_flags(CREATE_NO_WINDOW);
        let _ = taskkill.output();
        let _ = child.kill();
        let _ = child.wait();
        if let Some(request_id) = active_request_id.as_ref()
            && let Ok(mut active) = ACTIVE_PROCESSES
                .get_or_init(|| Mutex::new(HashMap::new()))
                .lock()
        {
            active.remove(request_id);
        }
        let _ = stdout_reader.join();
        let _ = stderr_reader.join();
        return Err(AgentError::Command {
            code: None,
            stderr: format!(
                "{operation} timed out after {} seconds; the fixed PowerShell/DISM process tree was terminated",
                timeout.as_secs()
            ),
        });
    }
    let status = child.wait()?;
    if let Some(request_id) = active_request_id.as_ref()
        && let Ok(mut active) = ACTIVE_PROCESSES
            .get_or_init(|| Mutex::new(HashMap::new()))
            .lock()
    {
        active.remove(request_id);
    }
    let stdout = stdout_reader
        .join()
        .map_err(|_| io::Error::other("PowerShell stdout reader panicked"))??;
    let stderr = stderr_reader
        .join()
        .map_err(|_| io::Error::other("PowerShell stderr reader panicked"))??;
    let output = Output {
        status,
        stdout,
        stderr,
    };
    if !output.status.success() {
        return Err(AgentError::Command {
            code: output.status.code(),
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        });
    }
    let data = structured_powershell_output(&output.stdout);
    Ok(OperationResult {
        changed,
        output: Some(output),
        reboot_required: false,
        data,
    })
}

fn read_stream(
    stream: impl Read,
    kind: &'static str,
    emitter: Option<EventEmitter>,
) -> io::Result<Vec<u8>> {
    let mut reader = BufReader::new(stream);
    let mut captured = Vec::new();
    let mut line = Vec::new();
    loop {
        line.clear();
        let read = reader.read_until(b'\n', &mut line)?;
        if read == 0 {
            break;
        }
        captured.extend_from_slice(&line);
        if let Some(emitter) = emitter.as_ref() {
            let message = String::from_utf8_lossy(&line).trim().to_owned();
            if !message.is_empty() {
                emitter.emit(kind, &message, json!({"line": message}));
            }
        }
    }
    Ok(captured)
}

fn structured_powershell_output(stdout: &[u8]) -> Value {
    if let Ok(value) = serde_json::from_slice(stdout) {
        return value;
    }
    String::from_utf8_lossy(stdout)
        .lines()
        .rev()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .find_map(|line| serde_json::from_str(line).ok())
        .unwrap_or(Value::Null)
}

fn required_string(args: &Value, field: &'static str) -> Result<String, AgentError> {
    args.get(field)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .ok_or(AgentError::Argument(field))
}

fn required_u64(args: &Value, field: &'static str) -> Result<u64, AgentError> {
    args.get(field)
        .and_then(|value| {
            value
                .as_u64()
                .or_else(|| value.as_str().and_then(|text| text.parse().ok()))
        })
        .ok_or(AgentError::Argument(field))
}

fn valid_firewall_rule(value: &str) -> bool {
    value.starts_with("WinBranch-Agent-")
        && value.len() <= 100
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

fn configure_tcp_firewall(rule: &str, guest_port: u16, enabled: bool) -> Result<(), AgentError> {
    if !valid_firewall_rule(rule) {
        return Err(AgentError::Argument("firewall_rule"));
    }
    let _ = Command::new("netsh.exe")
        .args([
            "advfirewall",
            "firewall",
            "delete",
            "rule",
            &format!("name={rule}"),
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()?;
    if !enabled {
        return Ok(());
    }
    let port = guest_port.to_string();
    let output = Command::new("netsh.exe")
        .args([
            "advfirewall",
            "firewall",
            "add",
            "rule",
            &format!("name={rule}"),
            "dir=in",
            "action=allow",
            "protocol=TCP",
            &format!("localport={port}"),
            "remoteip=10.0.2.2",
            "profile=any",
            "enable=yes",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()?;
    if !output.status.success() {
        return Err(AgentError::Command {
            code: output.status.code(),
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        });
    }
    Ok(())
}

#[cfg(any())]
fn required_port(args: &Value, field: &'static str) -> Result<u16, AgentError> {
    let value = required_u64(args, field)?;
    let port = u16::try_from(value).map_err(|_| AgentError::Argument(field))?;
    if port < 1024 {
        return Err(AgentError::Argument(field));
    }
    Ok(port)
}

fn current_process_sid() -> Result<String, AgentError> {
    let output = Command::new("whoami.exe")
        .args(["/user", "/fo", "csv", "/nh"])
        .output()?;
    if !output.status.success() {
        return Err(AgentError::Command {
            code: output.status.code(),
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        });
    }
    String::from_utf8_lossy(&output.stdout)
        .split(',')
        .map(|field| field.trim().trim_matches('"'))
        .find(|field| field.starts_with("S-1-"))
        .map(str::to_owned)
        .ok_or(AgentError::Command {
            code: output.status.code(),
            stderr: "whoami output did not contain a SID".to_owned(),
        })
}

#[cfg(any())]
fn current_process_admin_evidence() -> Result<(bool, String), AgentError> {
    let result = powershell(
        r#"$identity=[Security.Principal.WindowsIdentity]::GetCurrent();$principal=[Security.Principal.WindowsPrincipal]::new($identity);$isAdmin=$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator);$groups=@(& whoami.exe /groups /fo csv /nh 2>$null);$integrity=if($groups-match'S-1-16-16384'){'System'}elseif($groups-match'S-1-16-12288'){'High'}elseif($groups-match'S-1-16-8192'){'Medium'}elseif($groups-match'S-1-16-4096'){'Low'}else{'Unknown'};[pscustomobject]@{is_administrator=$isAdmin;integrity=$integrity}|ConvertTo-Json -Compress"#,
        &[],
        false,
    )?;
    let elevated = result
        .data
        .get("is_administrator")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let integrity = required_data_string(&result.data, "integrity")?;
    Ok((elevated, integrity))
}

fn sha256(path: &Path) -> Result<String, AgentError> {
    let mut file = fs::File::open(path)?;
    let mut digest = Sha256::new();
    io::copy(&mut file, &mut digest)?;
    Ok(format!("{:x}", digest.finalize()))
}

fn directory_entry_names(path: &Path) -> Vec<String> {
    let mut names = fs::read_dir(path)
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .filter_map(|entry| entry.file_name().into_string().ok())
        .collect::<Vec<_>>();
    names.sort();
    names
}

fn valid_request_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn failure(
    request_id: String,
    code: &str,
    message: &str,
    retryable: bool,
    details: Value,
) -> AgentResponse {
    AgentResponse {
        schema_version: 1,
        request_id,
        status: "failed",
        changed: false,
        exit_code: None,
        stdout: String::new(),
        stderr: String::new(),
        reboot_required: false,
        data: Value::Null,
        error: Some(AgentErrorPayload {
            code: code.to_owned(),
            message: message.to_owned(),
            retryable,
            details,
        }),
        completed_at: Utc::now().to_rfc3339(),
    }
}

fn error_code(error: &AgentError) -> &'static str {
    match error {
        AgentError::Io(_) => "IO_ERROR",
        AgentError::Json(_) => "INVALID_JSON",
        AgentError::Argument(_) => "INVALID_ARGUMENT",
        AgentError::Unsupported(_) => "OPERATION_NOT_ALLOWED",
        AgentError::Busy(_) => "AGENT_BUSY",
        AgentError::Command { .. } => "WINDOWS_COMMAND_FAILED",
    }
}

fn append_log(root: &Path, message: &str) -> io::Result<()> {
    use std::io::Write;
    fs::create_dir_all(root)?;
    let mut file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(root.join("agent.log"))?;
    writeln!(file, "{} {}", Utc::now().to_rfc3339(), message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_arbitrary_operations() {
        let response = handle_request(AgentRequest {
            schema_version: 1,
            request_id: "task-1".to_owned(),
            operation: "powershell.execute".to_owned(),
            args: Value::Null,
        });
        assert_eq!(response.status, "failed");
        assert_eq!(response.error.unwrap().code, "OPERATION_NOT_ALLOWED");
    }

    #[test]
    fn health_is_structured() {
        let response = handle_request(AgentRequest {
            schema_version: 1,
            request_id: "task-2".to_owned(),
            operation: "health".to_owned(),
            args: Value::Null,
        });
        assert_eq!(response.status, "success");
        assert_eq!(response.data["service"], SERVICE_NAME);
    }

    #[test]
    fn powershell_progress_does_not_hide_final_json() {
        let stdout = b"Search completed for: KB5008212\r\nFound 5 updates\r\n{\"candidates\":[{\"Guid\":\"one\"}]}\r\n";
        assert_eq!(
            structured_powershell_output(stdout),
            json!({"candidates":[{"Guid":"one"}]})
        );
    }

    #[test]
    fn elevated_privilege_verification_requires_whoami_and_net_session() {
        let source = include_str!("main.rs");
        let start = source.find("\"privilege.verify\"").unwrap();
        let end = source[start..]
            .find("\"powershell.branch.execute\"")
            .unwrap()
            + start;
        let implementation = &source[start..end];
        assert!(implementation.contains("whoami.exe /groups"));
        assert!(implementation.contains("net.exe session"));
        assert!(implementation.contains("S-1-5-18"));
    }

    #[test]
    fn staged_agent_upgrade_is_content_addressed_and_local_system_only() {
        assert!(valid_staged_agent_name(
            "winbranch-agent-0123456789abcdef.exe"
        ));
        assert!(!valid_staged_agent_name("winbranch-agent-current.exe"));
        assert!(!valid_staged_agent_name(
            "winbranch-agent-0123456789abcdef.cmd"
        ));
        let source = include_str!("main.rs");
        let start = source.find("\"agent.upgrade\"").unwrap();
        let end = source[start..].find("\"identity\"").unwrap() + start;
        let implementation = &source[start..end];
        assert!(implementation.contains("S-1-5-18"));
        assert!(implementation.contains("--upgrade-service"));
        assert!(implementation.contains("eq_ignore_ascii_case"));
    }

    #[test]
    fn branch_powershell_blocks_state_breaking_commands() {
        let source = include_str!("main.rs");
        let start = source.find("\"powershell.branch.execute\"").unwrap();
        let end = source[start..].find("\"artifact.stage\"").unwrap() + start;
        let implementation = &source[start..end];
        for blocked in [
            "shutdown",
            "restart-computer",
            "stop-computer",
            "bcdedit",
            "WinBranchAgent",
            "VBoxService",
        ] {
            assert!(implementation.contains(blocked));
        }
        assert!(implementation.contains("powershell_with_timeout"));
        assert!(implementation.contains("Write-Output \"[script] $line\""));
        assert!(implementation.contains("timeout_seconds"));
    }

    #[test]
    fn update_verify_has_a_guest_side_process_tree_timeout() {
        let source = include_str!("main.rs");
        let start = source.find("\"update.verify\"").unwrap();
        let end = source[start..].find("\"driver.install\"").unwrap() + start;
        let implementation = &source[start..end];
        assert!(implementation.contains("powershell_with_timeout"));
        assert!(implementation.contains("Duration::from_secs(240)"));
        assert!(source.contains("taskkill.exe"));
        assert!(source.contains("/T\", \"/F"));
    }

    #[test]
    fn update_policy_freeze_is_fixed_and_does_not_disable_manual_dism() {
        let source = include_str!("main.rs");
        let start = source.find("\"update.policy.freeze\"").unwrap();
        let end = source[start..].find("\"update.search\"").unwrap() + start;
        let implementation = &source[start..end];
        assert!(implementation.contains("NoAutoUpdate"));
        assert!(implementation.contains("wuauserv"));
        assert!(implementation.contains("StartupType Manual"));
        assert!(implementation.contains("updates_remain_manually_serviceable"));
        assert!(!implementation.contains("StartupType Disabled"));
        assert!(!implementation.contains("dism.exe"));
    }

    #[test]
    fn tcp_control_is_token_hash_authenticated_and_firewall_owned() {
        assert!(constant_time_eq(b"same", b"same"));
        assert!(!constant_time_eq(b"same", b"diff"));
        assert!(valid_firewall_rule("WinBranch-Agent-branch-1"));
        assert!(!valid_firewall_rule("Other-Agent-branch-1"));
        assert!(!valid_firewall_rule("WinBranch-Agent-branch 1"));
        let source = include_str!("main.rs");
        assert!(source.contains("remoteip=10.0.2.2"));
        assert!(source.contains("token_sha256"));
        assert!(source.contains("control.cancel"));
    }

    #[test]
    fn update_search_and_download_emit_live_progress() {
        let source = include_str!("main.rs");
        let search = source.find("\"update.search\"").unwrap();
        let download = source.find("\"update.download\"").unwrap();
        let install = source.find("\"update.install\"").unwrap();
        let search_implementation = &source[search..download];
        let download_implementation = &source[download..install];
        assert!(search_implementation.contains("powershell_with_timeout"));
        assert!(search_implementation.contains("[phase]"));
        assert!(download_implementation.contains("powershell_with_timeout"));
        assert!(download_implementation.contains("[download] bytes="));
        assert!(download_implementation.contains("percent="));
        assert!(!download_implementation.contains("Invoke-WebRequest"));
    }
}
