#![recursion_limit = "256"]

use chrono::Utc;
use rustls::{
    RootCertStore, ServerConfig, ServerConnection, StreamOwned,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    server::WebPkiClientVerifier,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
#[cfg(windows)]
use std::os::windows::{fs::MetadataExt, process::CommandExt};
use std::{
    collections::{HashMap, HashSet},
    env,
    ffi::OsString,
    fs::{self, OpenOptions},
    io::{self, BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    path::{Path, PathBuf},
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
const EXCHANGE_ROOT: &str = r"C:\ProgramData\WinBranch\exchange";
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
const MAX_EXCHANGE_FILES: usize = 10_000;
const MAX_EXCHANGE_BYTES: u64 = 16 * 1024 * 1024 * 1024;
const MAX_PAYLOAD_CAPTURE_BYTES: usize = 8 * 1024 * 1024;
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
static ACTIVE_PROCESSES: OnceLock<Mutex<HashMap<String, u32>>> = OnceLock::new();
static CANCELED_REQUESTS: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();

#[derive(Debug, Serialize, Deserialize)]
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
    tls_server_name: String,
    ca_certificate_path: String,
    server_certificate_path: String,
    server_private_key_path: String,
    ca_certificate_sha256: String,
    server_certificate_sha256: String,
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
    writers: Arc<Mutex<Vec<Box<dyn Write + Send>>>>,
    journal_directory: Option<PathBuf>,
}

impl EventEmitter {
    fn file(request_id: &str, path: &Path) -> Result<Self, AgentError> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let writer = OpenOptions::new().create(true).append(true).open(path)?;
        Ok(Self::new(request_id, vec![Box::new(writer)], None))
    }

    fn tcp(
        request_id: &str,
        stream: impl Write + Send + 'static,
        journal_directory: &Path,
    ) -> Result<Self, AgentError> {
        fs::create_dir_all(journal_directory)?;
        let journal = OpenOptions::new()
            .create(true)
            .append(true)
            .open(journal_directory.join("events.jsonl"))?;
        Ok(Self::new(
            request_id,
            vec![Box::new(stream), Box::new(journal)],
            Some(journal_directory.to_path_buf()),
        ))
    }

    fn new(
        request_id: &str,
        writers: Vec<Box<dyn Write + Send>>,
        journal_directory: Option<PathBuf>,
    ) -> Self {
        Self {
            request_id: request_id.to_owned(),
            sequence: Arc::new(Mutex::new(0)),
            writers: Arc::new(Mutex::new(writers)),
            journal_directory,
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
        let Ok(mut writers) = self.writers.lock() else {
            return;
        };
        for writer in writers.iter_mut() {
            let _ = writer.write_all(&body);
            let _ = writer.write_all(b"\n");
            let _ = writer.flush();
        }
    }

    fn write_frame(&self, frame: &Value) -> Result<(), AgentError> {
        let body = serde_json::to_vec(frame)?;
        let mut writers = self
            .writers
            .lock()
            .map_err(|_| io::Error::other("event writer is poisoned"))?;
        let Some(network) = writers.first_mut() else {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "TCP event writer disconnected",
            )
            .into());
        };
        network.write_all(&body)?;
        network.write_all(b"\n")?;
        network.flush()?;
        Ok(())
    }

    fn update_job_state(&self, status: &str, process_id: Option<u32>, extra: Value) {
        let Some(directory) = self.journal_directory.as_ref() else {
            return;
        };
        let _ = write_persistent_job_state(directory, &self.request_id, status, process_id, extra);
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
    #[error("operation was canceled by request: {0}")]
    Canceled(String),
    #[error("exchange path policy violation: {0}")]
    ExchangePath(String),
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

#[derive(Debug)]
struct ExchangePrepareResult {
    exchange_root: String,
    guest_path: String,
    changed: bool,
    created_directories: bool,
    replaced_existing_file: bool,
}

#[derive(Debug, Serialize)]
struct ExchangeFileEntry {
    relative_path: String,
    guest_path: String,
    size_bytes: u64,
    sha256: String,
    modified_at: Option<String>,
}

#[derive(Debug, Serialize)]
struct ExchangeInspection {
    exchange_root: String,
    guest_path: String,
    requested_relative_path: String,
    kind: &'static str,
    directories: Vec<String>,
    files: Vec<ExchangeFileEntry>,
    total_size_bytes: u64,
}

#[derive(Debug, Serialize)]
struct ExchangePathEvidence {
    exchange_root: String,
    guest_path: String,
    requested_relative_path: String,
    exists: bool,
    kind: Option<&'static str>,
    size_bytes: Option<u64>,
    sha256: Option<String>,
    inspection: Option<ExchangeInspection>,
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
    recover_interrupted_journals(Path::new(DEFAULT_ROOT))?;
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
                    let root = root.to_path_buf();
                    thread::spawn(move || {
                        if let Err(error) = handle_tcp_connection(stream, &config, &root) {
                            let _ = append_log(
                                &root,
                                &format!("mTLS control connection failed: {error}"),
                            );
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
    stream: TcpStream,
    config: &TcpControlConfig,
    root: &Path,
) -> Result<(), AgentError> {
    // On Windows an accepted socket can inherit the listener's nonblocking
    // mode. rustls' blocking StreamOwned handshake then surfaces
    // WSAEWOULDBLOCK (10035) as a fatal I/O error before the request journal
    // is created. Keep only the listener nonblocking; each short-lived,
    // timeout-bounded client connection is blocking.
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(Duration::from_secs(30)))?;
    stream.set_write_timeout(Some(Duration::from_secs(30)))?;
    let tls_config = load_tls_server_config(config)?;
    let connection = ServerConnection::new(tls_config)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))?;
    let mut stream = StreamOwned::new(connection, stream);
    let mut line = String::new();
    {
        let mut reader = BufReader::new(&mut stream);
        reader.read_line(&mut line)?;
    }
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
    if envelope.request.operation == "control.replay" {
        return replay_tcp_journal(stream, root, &envelope.request.args);
    }
    let request_id = envelope.request.request_id.clone();
    let journal_directory = root.join("journal").join(&request_id);
    if journal_directory.join("result.json").is_file() {
        return replay_tcp_journal(
            stream,
            root,
            &json!({"request_id": request_id, "after_sequence": 0}),
        );
    }
    fs::create_dir_all(&journal_directory)?;
    atomic_write_json(
        &journal_directory.join("request.json"),
        &serde_json::to_value(&envelope.request)?,
    )?;
    let emitter = EventEmitter::tcp(&request_id, stream, &journal_directory)?;
    emitter.update_job_state(
        "RUNNING",
        None,
        json!({"operation": envelope.request.operation}),
    );
    let response = handle_request_with_emitter(envelope.request, Some(&emitter));
    atomic_write_json(
        &journal_directory.join("result.json"),
        &serde_json::to_value(&response)?,
    )?;
    let was_canceled = response
        .error
        .as_ref()
        .is_some_and(|error| error.code == "OPERATION_CANCELED");
    emitter.update_job_state(
        if was_canceled {
            "CANCELED"
        } else if response.status == "success" {
            "COMPLETED"
        } else {
            "FAILED"
        },
        None,
        json!({"status": response.status, "error": response.error}),
    );
    let frame = json!({"frame_type":"result","response":response});
    emitter.write_frame(&frame)
}

fn load_tls_server_config(config: &TcpControlConfig) -> Result<Arc<ServerConfig>, AgentError> {
    let ca = fs::read(&config.ca_certificate_path)?;
    let server_certificate = fs::read(&config.server_certificate_path)?;
    let server_key = fs::read(&config.server_private_key_path)?;
    if sha256_bytes(&ca) != config.ca_certificate_sha256
        || sha256_bytes(&server_certificate) != config.server_certificate_sha256
    {
        return Err(AgentError::Argument("TLS certificate SHA-256"));
    }
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(ca))
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))?;
    let verifier = WebPkiClientVerifier::builder(Arc::new(roots))
        .build()
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))?;
    let tls = ServerConfig::builder()
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            vec![CertificateDer::from(server_certificate)],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(server_key)),
        )
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))?;
    Ok(Arc::new(tls))
}

fn replay_tcp_journal(
    stream: StreamOwned<ServerConnection, TcpStream>,
    root: &Path,
    args: &Value,
) -> Result<(), AgentError> {
    let request_id = required_string(args, "request_id")?;
    if !valid_request_id(&request_id) {
        return Err(AgentError::Argument("request_id"));
    }
    let after_sequence = args
        .get("after_sequence")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let directory = root.join("journal").join(&request_id);
    let emitter = EventEmitter::tcp(&request_id, stream, &directory)?;
    if !directory.join("request.json").is_file() {
        return emitter.write_frame(&json!({
            "frame_type": "replay_missing",
            "request_id": request_id
        }));
    }
    if let Ok(events) = fs::read_to_string(directory.join("events.jsonl")) {
        for line in events.lines() {
            let Ok(event) = serde_json::from_str::<Value>(line) else {
                continue;
            };
            if event.get("sequence").and_then(Value::as_u64).unwrap_or(0) > after_sequence {
                emitter.write_frame(&event)?;
            }
        }
    }
    let result = directory.join("result.json");
    if result.is_file() {
        let response: Value = serde_json::from_slice(&fs::read(result)?)?;
        emitter.write_frame(&json!({"frame_type": "result", "response": response}))
    } else {
        emitter.write_frame(&json!({
            "frame_type": "replay_pending",
            "request_id": request_id
        }))
    }
}

fn sha256_text(value: &str) -> String {
    let mut digest = Sha256::new();
    digest.update(value.as_bytes());
    hex::encode(digest.finalize())
}

fn sha256_bytes(value: &[u8]) -> String {
    let mut digest = Sha256::new();
    digest.update(value);
    hex::encode(digest.finalize())
}

fn atomic_write_json(path: &Path, value: &impl Serialize) -> Result<(), AgentError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let temporary = path.with_extension(format!(
        "{}.tmp",
        Utc::now().timestamp_nanos_opt().unwrap_or_default()
    ));
    fs::write(&temporary, serde_json::to_vec_pretty(value)?)?;
    fs::rename(temporary, path)?;
    Ok(())
}

fn write_persistent_job_state(
    directory: &Path,
    request_id: &str,
    status: &str,
    process_id: Option<u32>,
    extra: Value,
) -> Result<(), AgentError> {
    atomic_write_json(
        &directory.join("state.json"),
        &json!({
            "schema_version": 1,
            "request_id": request_id,
            "status": status,
            "process_id": process_id,
            "updated_at": Utc::now().to_rfc3339(),
            "data": extra,
        }),
    )
}

fn recover_interrupted_journals(root: &Path) -> Result<(), AgentError> {
    let journal_root = root.join("journal");
    fs::create_dir_all(&journal_root)?;
    for entry in fs::read_dir(journal_root)? {
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            continue;
        }
        let request_id = entry.file_name().to_string_lossy().into_owned();
        if !valid_request_id(&request_id) {
            continue;
        }
        let state_path = entry.path().join("state.json");
        let Ok(state) = fs::read(&state_path)
            .ok()
            .and_then(|body| serde_json::from_slice::<Value>(&body).ok())
            .ok_or(())
        else {
            continue;
        };
        if matches!(
            state.get("status").and_then(Value::as_str),
            Some("RUNNING" | "CANCEL_REQUESTED")
        ) {
            write_persistent_job_state(
                &entry.path(),
                &request_id,
                "SESSION_LOST_AGENT_RESTART",
                None,
                json!({"previous_state": state}),
            )?;
        }
    }
    Ok(())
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
            r#"$os=Get-CimInstance Win32_OperatingSystem;$p=Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion';[pscustomobject]@{caption=$os.Caption;version=$os.Version;build=$p.CurrentBuild;current_build_number=$p.CurrentBuildNumber;ubr=$p.UBR;build_lab_ex=$p.BuildLabEx;architecture=$os.OSArchitecture;computer_name=$env:COMPUTERNAME;last_boot_up_time=$os.LastBootUpTime.ToUniversalTime().ToString('o');display_version=$p.DisplayVersion;release_id=$p.ReleaseId;edition_id=$p.EditionID;composition_edition_id=$p.CompositionEditionID;installation_type=$p.InstallationType;product_name=$p.ProductName}|ConvertTo-Json -Compress"#,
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
            let tls_server_name = required_string(args, "tls_server_name")?;
            if !valid_tls_server_name(&tls_server_name) {
                return Err(AgentError::Argument("tls_server_name"));
            }
            let ca_certificate_sha256 = required_string(args, "ca_certificate_sha256")?;
            let server_certificate_sha256 = required_string(args, "server_certificate_sha256")?;
            let server_private_key_sha256 = required_string(args, "server_private_key_sha256")?;
            for digest in [
                &ca_certificate_sha256,
                &server_certificate_sha256,
                &server_private_key_sha256,
            ] {
                if digest.len() != 64 || !digest.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                    return Err(AgentError::Argument("TLS asset SHA-256"));
                }
            }
            let ca = read_staged_control_asset(
                &required_string(args, "staged_ca_certificate_path")?,
                &ca_certificate_sha256,
            )?;
            let server_certificate = read_staged_control_asset(
                &required_string(args, "staged_server_certificate_path")?,
                &server_certificate_sha256,
            )?;
            let server_private_key = read_staged_control_asset(
                &required_string(args, "staged_server_private_key_path")?,
                &server_private_key_sha256,
            )?;
            let tls_directory = Path::new(DEFAULT_ROOT).join("control").join("tls");
            fs::create_dir_all(&tls_directory)?;
            let ca_path = tls_directory.join("ca.der");
            let server_certificate_path = tls_directory.join("server-cert.der");
            let server_private_key_path = tls_directory.join("server-key.der");
            atomic_write_bytes(&ca_path, &ca)?;
            atomic_write_bytes(&server_certificate_path, &server_certificate)?;
            atomic_write_bytes(&server_private_key_path, &server_private_key)?;
            configure_tcp_firewall(&firewall_rule, guest_port, true)?;
            let config = TcpControlConfig {
                enabled: true,
                guest_port,
                token_sha256: token_sha256.to_ascii_lowercase(),
                firewall_rule: firewall_rule.clone(),
                tls_server_name: tls_server_name.clone(),
                ca_certificate_path: ca_path.to_string_lossy().into_owned(),
                server_certificate_path: server_certificate_path.to_string_lossy().into_owned(),
                server_private_key_path: server_private_key_path.to_string_lossy().into_owned(),
                ca_certificate_sha256: ca_certificate_sha256.to_ascii_lowercase(),
                server_certificate_sha256: server_certificate_sha256.to_ascii_lowercase(),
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
                    "encrypted": true,
                    "mutual_tls": true,
                    "tls_server_name": tls_server_name,
                    "ca_certificate_sha256": ca_certificate_sha256,
                    "server_certificate_sha256": server_certificate_sha256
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
                        "encrypted": true,
                        "mutual_tls": true,
                        "tls_server_name": config.tls_server_name,
                        "ca_certificate_sha256": config.ca_certificate_sha256,
                        "server_certificate_sha256": config.server_certificate_sha256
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
            let journals = active
                .keys()
                .filter_map(|request_id| {
                    let path = Path::new(DEFAULT_ROOT)
                        .join("journal")
                        .join(request_id)
                        .join("state.json");
                    fs::read(path)
                        .ok()
                        .and_then(|body| serde_json::from_slice::<Value>(&body).ok())
                        .map(|state| (request_id.clone(), state))
                })
                .collect::<HashMap<_, _>>();
            Ok(OperationResult {
                changed: false,
                output: None,
                reboot_required: false,
                data: json!({"active_requests": active, "persistent_journal": journals}),
            })
        }
        "control.journal.status" => {
            let request_id = required_string(args, "request_id")?;
            if !valid_request_id(&request_id) {
                return Err(AgentError::Argument("request_id"));
            }
            let journal = Path::new(DEFAULT_ROOT).join("journal").join(&request_id);
            let request_exists = journal.join("request.json").is_file();
            let state = fs::read(journal.join("state.json"))
                .ok()
                .and_then(|body| serde_json::from_slice::<Value>(&body).ok());
            let result = fs::read(journal.join("result.json"))
                .ok()
                .and_then(|body| serde_json::from_slice::<Value>(&body).ok());
            let event_count = fs::read_to_string(journal.join("events.jsonl"))
                .map(|body| body.lines().count())
                .unwrap_or(0);
            Ok(OperationResult {
                changed: false,
                output: None,
                reboot_required: false,
                data: json!({
                    "request_id": request_id,
                    "exists": request_exists,
                    "state": state,
                    "result": result,
                    "event_count": event_count
                }),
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
                CANCELED_REQUESTS
                    .get_or_init(|| Mutex::new(HashSet::new()))
                    .lock()
                    .map_err(|_| io::Error::other("canceled request registry is poisoned"))?
                    .insert(request_id.clone());
                let journal = Path::new(DEFAULT_ROOT).join("journal").join(&request_id);
                write_persistent_job_state(
                    &journal,
                    &request_id,
                    "CANCEL_REQUESTED",
                    Some(pid),
                    json!({"source": "control.cancel"}),
                )?;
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
                write_persistent_job_state(
                    &journal,
                    &request_id,
                    "CANCELED",
                    Some(pid),
                    json!({"taskkill_exit_code": output.status.code()}),
                )?;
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
            let tls_directory = Path::new(DEFAULT_ROOT).join("control").join("tls");
            if tls_directory.exists() {
                fs::remove_dir_all(tls_directory)?;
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
        "boot.recovery.suppress" => powershell(
            r#"$ErrorActionPreference='Stop';function Invoke-BcdSet([string]$Object,[string]$Element,[string]$Value){$lines=@(& bcdedit.exe /set $Object $Element $Value 2>&1|ForEach-Object{$_.ToString()});if($LASTEXITCODE-ne 0){throw "BCDEdit failed for $Object $Element $Value (exit=$LASTEXITCODE): $($lines-join[Environment]::NewLine)"}};$currentObject='{current}';$bootManagerObject='{bootmgr}';$beforeCurrent=(& bcdedit.exe /enum $currentObject 2>&1|Out-String);$beforeBootManager=(& bcdedit.exe /enum $bootManagerObject 2>&1|Out-String);Invoke-BcdSet $currentObject 'recoveryenabled' 'No';Invoke-BcdSet $currentObject 'bootstatuspolicy' 'IgnoreAllFailures';Invoke-BcdSet $bootManagerObject 'displaybootmenu' 'No';Invoke-BcdSet $bootManagerObject 'timeout' '0';$current=(& bcdedit.exe /enum $currentObject 2>&1|Out-String);if($LASTEXITCODE-ne 0){throw 'BCDEdit could not enumerate the current loader'};$bootManager=(& bcdedit.exe /enum $bootManagerObject 2>&1|Out-String);if($LASTEXITCODE-ne 0){throw 'BCDEdit could not enumerate the boot manager'};$recoveryDisabled=($current-match'(?im)^\s*recoveryenabled\s+No\s*$');$failuresIgnored=($current-match'(?im)^\s*bootstatuspolicy\s+IgnoreAllFailures\s*$');$menuDisabled=($bootManager-match'(?im)^\s*displaybootmenu\s+No\s*$');$zeroTimeout=($bootManager-match'(?im)^\s*timeout\s+0\s*$');if(-not($recoveryDisabled-and$failuresIgnored-and$menuDisabled-and$zeroTimeout)){throw "interactive boot recovery suppression verification failed`nCURRENT:`n$current`nBOOTMGR:`n$bootManager"};$beforeReady=($beforeCurrent-match'(?im)^\s*recoveryenabled\s+No\s*$')-and($beforeCurrent-match'(?im)^\s*bootstatuspolicy\s+IgnoreAllFailures\s*$')-and($beforeBootManager-match'(?im)^\s*displaybootmenu\s+No\s*$')-and($beforeBootManager-match'(?im)^\s*timeout\s+0\s*$');[pscustomobject]@{recovery_enabled=$false;recovery_ui_suppressed=$true;boot_failures_ignored=$true;display_boot_menu=$false;boot_menu_timeout_seconds=0;normal_boot_preferred=$true;changed=(-not$beforeReady);current_bcd=$current;boot_manager_bcd=$bootManager}|ConvertTo-Json -Compress -Depth 3"#,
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
                r#"param($Guid,$ModuleVersion,$Destination,$ExpectedSize)$ErrorActionPreference='Stop';[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12;Write-Output "[phase] resolving catalog links for $Guid";Import-Module MSCatalogLTS -RequiredVersion $ModuleVersion -Force;$module=Get-Module MSCatalogLTS;$links=@(& $module {param($Id) Get-UpdateLinks -Guid $Id} $Guid);$links=@($links|Where-Object{$_.URL -match '\.msu(?:\?|$)'});if($links.Count-eq 0){throw 'catalog GUID has no MSU download links'};New-Item -ItemType Directory -Force -Path $Destination|Out-Null;$files=@();foreach($link in $links){$uri=[uri]$link.URL;if($uri.Scheme-ne 'https' -or ($uri.Host -notmatch '(^|\.)download\.windowsupdate\.com$' -and $uri.Host -notmatch '(^|\.)dl\.delivery\.mp\.microsoft\.com$')){throw "catalog returned an untrusted download URL: $($link.URL)"};$name=[IO.Path]::GetFileName($uri.AbsolutePath);if(-not$name.EndsWith('.msu',[StringComparison]::OrdinalIgnoreCase)){throw 'catalog URL is not an MSU'};$target=Join-Path $Destination $name;$reused=$false;$offset=[int64]0;if(Test-Path -LiteralPath $target){$existing=Get-Item -LiteralPath $target;if($existing.Length-eq[int64]$ExpectedSize){$reused=$true}elseif($existing.Length-lt[int64]$ExpectedSize){$offset=$existing.Length}else{throw "existing MSU size drift: expected at most $ExpectedSize, got $($existing.Length)"}};if(-not$reused){Write-Output "[download] starting file=$name bytes=$offset total=$ExpectedSize";$request=[Net.HttpWebRequest]::Create($uri.AbsoluteUri);$request.AllowAutoRedirect=$true;if($offset-gt0){$request.AddRange($offset)};$response=$request.GetResponse();$partial=($offset-gt0-and[int]$response.StatusCode-eq 206);if(-not$partial){$offset=0};$input=$response.GetResponseStream();$mode=if($partial){[IO.FileMode]::Append}else{[IO.FileMode]::Create};$output=[IO.File]::Open($target,$mode,[IO.FileAccess]::Write,[IO.FileShare]::Read);try{$buffer=New-Object byte[] 1048576;$total=[int64]$offset;$last=[DateTime]::UtcNow;while(($read=$input.Read($buffer,0,$buffer.Length))-gt 0){$output.Write($buffer,0,$read);$total+=$read;if(([DateTime]::UtcNow-$last).TotalSeconds-ge 2){$percent=if([int64]$ExpectedSize-gt 0){[math]::Round(($total*100.0)/[int64]$ExpectedSize,1)}else{0};Write-Output "[download] bytes=$total total=$ExpectedSize percent=$percent";$last=[DateTime]::UtcNow}}}finally{$output.Dispose();$input.Dispose();$response.Dispose()};Write-Output "[download] completed bytes=$total total=$ExpectedSize"};$item=Get-Item -LiteralPath $target;if($item.Length-ne[int64]$ExpectedSize){throw "downloaded MSU size mismatch: expected $ExpectedSize, got $($item.Length)"};Write-Output "[phase] hashing $name";$sha1Hex=(Get-FileHash -LiteralPath $item.FullName -Algorithm SHA1).Hash;$sha1Bytes=for($i=0;$i-lt$sha1Hex.Length;$i+=2){[Convert]::ToByte($sha1Hex.Substring($i,2),16)};$sha1Base64=[Convert]::ToBase64String([byte[]]$sha1Bytes);if($link.SHA1-and$sha1Base64-ne$link.SHA1){throw 'downloaded MSU Catalog SHA-1 mismatch'};$files+=[pscustomobject]@{guid=$Guid;url=$uri.AbsoluteUri;path=$item.FullName;file_name=$item.Name;size_bytes=$item.Length;sha256=(Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash;catalog_sha1=$link.SHA1;reused=$reused;resumed_from_bytes=$offset}};[pscustomobject]@{guid=$Guid;module_version=$ModuleVersion;files=$files}|ConvertTo-Json -Compress -Depth 5"#,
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
        "file.exchange.prepare" => {
            let project = required_string(args, "project")?;
            let branch = required_string(args, "branch")?;
            let relative_path = required_string(args, "relative_path")?;
            let kind = required_string(args, "kind")?;
            let create_directories = required_bool(args, "create_directories")?;
            let overwrite = required_bool(args, "overwrite")?;
            let prepared = prepare_exchange_destination(
                &project,
                &branch,
                &relative_path,
                &kind,
                create_directories,
                overwrite,
            )?;
            Ok(OperationResult {
                changed: prepared.changed,
                output: None,
                reboot_required: false,
                data: json!({
                    "exchange_root": prepared.exchange_root,
                    "guest_path": prepared.guest_path,
                    "relative_path": relative_path,
                    "kind": kind,
                    "created_directories": prepared.created_directories,
                    "replaced_existing_file": prepared.replaced_existing_file,
                }),
            })
        }
        "file.exchange.inspect" => {
            let project = required_string(args, "project")?;
            let branch = required_string(args, "branch")?;
            let relative_path = required_string(args, "relative_path")?;
            let inspection = inspect_exchange_path(&project, &branch, &relative_path)?;
            Ok(OperationResult {
                changed: false,
                output: None,
                reboot_required: false,
                data: serde_json::to_value(inspection)?,
            })
        }
        "file.exchange.evidence" => {
            let project = required_string(args, "project")?;
            let branch = required_string(args, "branch")?;
            let relative_paths = args
                .get("relative_paths")
                .and_then(Value::as_array)
                .ok_or(AgentError::Argument("relative_paths"))?;
            if relative_paths.is_empty() || relative_paths.len() > MAX_EXCHANGE_FILES {
                return Err(AgentError::ExchangePath(format!(
                    "evidence request must contain 1..={MAX_EXCHANGE_FILES} relative paths"
                )));
            }
            let mut evidence = Vec::with_capacity(relative_paths.len());
            for relative_path in relative_paths {
                let relative_path = relative_path
                    .as_str()
                    .ok_or(AgentError::Argument("relative_paths[]"))?;
                evidence.push(exchange_path_evidence(&project, &branch, relative_path)?);
            }
            Ok(OperationResult {
                changed: false,
                output: None,
                reboot_required: false,
                data: json!({
                    "policy_version":"file-exchange-evidence-v1",
                    "paths":evidence,
                }),
            })
        }
        "file.exchange.commit" => {
            let project = required_string(args, "project")?;
            let branch = required_string(args, "branch")?;
            let temporary_relative_path = required_string(args, "temporary_relative_path")?;
            let destination_relative_path = required_string(args, "destination_relative_path")?;
            let expected_sha256 = required_string(args, "sha256")?;
            let expected_size_bytes = required_u64(args, "size_bytes")?;
            let overwrite = required_bool(args, "overwrite")?;
            let committed = commit_exchange_upload(
                &project,
                &branch,
                &temporary_relative_path,
                &destination_relative_path,
                &expected_sha256,
                expected_size_bytes,
                overwrite,
            )?;
            Ok(OperationResult {
                changed: true,
                output: None,
                reboot_required: false,
                data: committed,
            })
        }
        "file.exchange.abort" => {
            let project = required_string(args, "project")?;
            let branch = required_string(args, "branch")?;
            let temporary_relative_path = required_string(args, "temporary_relative_path")?;
            let removed = abort_exchange_upload(&project, &branch, &temporary_relative_path)?;
            Ok(OperationResult {
                changed: removed,
                output: None,
                reboot_required: false,
                data: json!({"removed": removed}),
            })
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
                r#"param($ScriptPath,$ExpectedSha256)$ErrorActionPreference='Stop';$root='C:\ProgramData\WinBranch\scripts';$full=[IO.Path]::GetFullPath($ScriptPath);if(-not$full.StartsWith($root+'\',[StringComparison]::OrdinalIgnoreCase)-or[IO.Path]::GetExtension($full)-ne'.ps1'){throw 'branch script must be a .ps1 below the WinBranch script root'};if(-not(Test-Path -LiteralPath $full -PathType Leaf)){throw 'branch script is missing'};$actual=(Get-FileHash -LiteralPath $full -Algorithm SHA256).Hash;if($actual-ne$ExpectedSha256){throw 'branch script SHA-256 mismatch'};$tokens=$null;$errors=$null;$ast=[Management.Automation.Language.Parser]::ParseFile($full,[ref]$tokens,[ref]$errors);if($errors.Count-gt0){throw ('PowerShell parse failed: '+(($errors|ForEach-Object{$_.Message})-join'; '))};$blocked=@('shutdown','shutdown.exe','restart-computer','stop-computer','suspend-computer','restart-service','stop-service','set-service','remove-service','sc','sc.exe','taskkill','taskkill.exe','schtasks','schtasks.exe','rundll32','rundll32.exe','wmic','wmic.exe','powershell','powershell.exe','pwsh','pwsh.exe','cmd','cmd.exe','invoke-expression','iex','invoke-command','start-process');$commands=@($ast.FindAll({param($node)$node-is[Management.Automation.Language.CommandAst]},$true));foreach($command in $commands){$name=$command.GetCommandName();if(-not$name){throw 'dynamic command invocation is blocked'};$leaf=[IO.Path]::GetFileName($name).ToLowerInvariant();if(@('bcdedit','bcdedit.exe')-contains$leaf){$text=($command.Extent.Text-replace'\s+',' ').Trim();$enum='(?i)^bcdedit(?:\.exe)? /enum (?:(?:"\{current\}")|(?:\{current\}))$';$settings='(?i)^bcdedit(?:\.exe)? /dbgsettings$';if($text-notmatch$enum-and$text-notmatch$settings){throw "blocked command in branch PowerShell: $name"}}elseif($blocked-contains$leaf){throw "blocked command in branch PowerShell: $name"}};$exits=@($ast.FindAll({param($node)$node-is[Management.Automation.Language.ExitStatementAst]},$true));if($exits.Count-gt0){throw 'exit statements are blocked'};$source=Get-Content -LiteralPath $full -Raw;if($source-match'(?i)C:\\ProgramData\\WinBranch|VBoxService|WinBranchAgent'){throw 'scripts may not modify WinBranch or Guest Additions control resources'};$output=New-Object Collections.Generic.List[string];& $full 2>&1|ForEach-Object{$line=$_.ToString();[void]$output.Add($line);Write-Output "[script] $line"};[pscustomobject]@{executed=$true;run_as=[Security.Principal.WindowsIdentity]::GetCurrent().Name;sid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value;script_path=$full;sha256=$actual;stdout=($output-join[Environment]::NewLine)}|ConvertTo-Json -Compress -Depth 4"#,
                &[script_path, expected_sha256],
                true,
                Duration::from_secs(timeout_seconds),
                "powershell.branch.execute",
                emitter,
            )
        }
        "payload.run" => {
            let project = required_string(args, "project")?;
            let branch = required_string(args, "branch")?;
            let entry_relative_path = required_string(args, "entry_relative_path")?;
            let expected_sha256 = required_string(args, "sha256")?;
            let execution_profile = required_string(args, "execution_profile")?;
            let timeout_seconds = required_u64(args, "timeout_seconds")?;
            if execution_profile != "UNRESTRICTED_SYSTEM" {
                return Err(AgentError::Argument(
                    "payload.run execution_profile must be UNRESTRICTED_SYSTEM",
                ));
            }
            if !(1..=86_400).contains(&timeout_seconds) {
                return Err(AgentError::Argument("timeout_seconds"));
            }
            let argv = args
                .get("argv")
                .and_then(Value::as_array)
                .ok_or(AgentError::Argument("argv"))?
                .iter()
                .map(|value| {
                    value
                        .as_str()
                        .filter(|value| value.len() <= 32_767 && !value.contains('\0'))
                        .map(str::to_owned)
                        .ok_or(AgentError::Argument("argv"))
                })
                .collect::<Result<Vec<_>, _>>()?;
            if argv.len() > 256 {
                return Err(AgentError::Argument("argv"));
            }
            let root = ensure_exchange_root(&project, &branch, false)?;
            let relative = exchange_relative_path(&entry_relative_path)?;
            let entry = root.join(relative);
            ensure_path_has_no_reparse(&entry)?;
            let metadata = fs::symlink_metadata(&entry)?;
            reject_reparse_metadata(&entry, &metadata)?;
            if !metadata.is_file() {
                return Err(AgentError::ExchangePath(
                    "payload entry is not a regular file".to_owned(),
                ));
            }
            let actual_sha256 = sha256(&entry)?;
            if !actual_sha256.eq_ignore_ascii_case(&expected_sha256) {
                return Err(AgentError::ExchangePath(
                    "payload entry SHA-256 mismatch".to_owned(),
                ));
            }
            run_payload_with_timeout(&entry, &argv, Duration::from_secs(timeout_seconds), emitter)
        }
        "payload.output.delete" => {
            let request_id = required_string(args, "request_id")?;
            if !valid_request_id(&request_id) {
                return Err(AgentError::Argument("request_id"));
            }
            let outbox = Path::new(DEFAULT_ROOT).join("outbox");
            let stdout_path = outbox.join(format!("{request_id}.stdout.bin"));
            let stderr_path = outbox.join(format!("{request_id}.stderr.bin"));
            let response_path = outbox.join(format!("{request_id}.result.json"));
            let events_path = outbox.join(format!("{request_id}.result.events.jsonl"));
            let mut removed = Vec::new();
            for path in [&stdout_path, &stderr_path, &response_path, &events_path] {
                if path.is_file() {
                    fs::remove_file(path)?;
                    removed.push(path.to_string_lossy().into_owned());
                }
            }
            let journal = Path::new(DEFAULT_ROOT).join("journal").join(&request_id);
            if journal.is_dir()
                && journal.join("result.json").is_file()
                && fs::read(journal.join("request.json"))
                    .ok()
                    .and_then(|body| serde_json::from_slice::<AgentRequest>(&body).ok())
                    .is_some_and(|request| request.operation == "payload.run")
            {
                remove_exchange_tree_verified(&journal)?;
                removed.push(journal.to_string_lossy().into_owned());
            }
            Ok(OperationResult {
                changed: !removed.is_empty(),
                output: None,
                reboot_required: false,
                data: json!({"request_id":request_id,"removed":removed}),
            })
        }
        "payload.delete" => {
            let project = required_string(args, "project")?;
            let branch = required_string(args, "branch")?;
            let payload_id = required_string(args, "payload_id")?;
            validate_exchange_identifier(&payload_id, "payload_id")?;
            if !payload_id.starts_with("payload-") {
                return Err(AgentError::Argument("payload_id"));
            }
            let expected_manifest = args
                .get("manifest")
                .cloned()
                .ok_or(AgentError::Argument("manifest"))?;
            let payload_relative_path = format!("payloads/{payload_id}");
            let root = ensure_exchange_root(&project, &branch, false)?;
            let (removed, actual_manifest) =
                delete_payload_tree_at(&root, &payload_relative_path, &expected_manifest)?;
            Ok(OperationResult {
                changed: removed,
                output: None,
                reboot_required: false,
                data: json!({
                    "project":project,
                    "branch":branch,
                    "payload_id":payload_id,
                    "relative_path":payload_relative_path,
                    "manifest":actual_manifest,
                    "removed":removed,
                }),
            })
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
        if let Some(emitter) = emitter {
            emitter.update_job_state("RUNNING", Some(child.id()), json!({"operation": operation}));
            emitter.emit(
                "process.started",
                format!("{operation} process {} started", child.id()),
                json!({"process_id": child.id(), "operation": operation}),
            );
        }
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
    let canceled = active_request_id.as_ref().is_some_and(|request_id| {
        CANCELED_REQUESTS
            .get_or_init(|| Mutex::new(HashSet::new()))
            .lock()
            .map(|mut canceled| canceled.remove(request_id))
            .unwrap_or(false)
    });
    if canceled {
        return Err(AgentError::Canceled(
            active_request_id.unwrap_or_else(|| "unknown".to_owned()),
        ));
    }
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

fn run_payload_with_timeout(
    executable: &Path,
    argv: &[String],
    timeout: Duration,
    emitter: Option<&EventEmitter>,
) -> Result<OperationResult, AgentError> {
    let working_directory = executable.parent().ok_or_else(|| {
        AgentError::ExchangePath("payload entry has no working directory".to_owned())
    })?;
    let mut command = Command::new(executable);
    command
        .args(argv)
        .current_dir(working_directory)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW);
    let mut child = command.spawn()?;
    let process_id = child.id();
    let active_request_id = emitter.map(|emitter| emitter.request_id.clone());
    if let Some(request_id) = active_request_id.as_ref() {
        ACTIVE_PROCESSES
            .get_or_init(|| Mutex::new(HashMap::new()))
            .lock()
            .map_err(|_| io::Error::other("active process registry is poisoned"))?
            .insert(request_id.clone(), process_id);
    }
    if let Some(emitter) = emitter {
        emitter.update_job_state(
            "RUNNING",
            Some(process_id),
            json!({"operation":"payload.run","executable":executable}),
        );
        emitter.emit(
            "process.started",
            format!("payload process {process_id} started"),
            json!({"process_id":process_id,"operation":"payload.run"}),
        );
    }
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("payload stdout pipe is missing"))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| io::Error::other("payload stderr pipe is missing"))?;
    let stdout_emitter = emitter.cloned();
    let stderr_emitter = emitter.cloned();
    let stdout_reader = thread::spawn(move || {
        read_stream_bounded(stdout, "stdout", stdout_emitter, MAX_PAYLOAD_CAPTURE_BYTES)
    });
    let stderr_reader = thread::spawn(move || {
        read_stream_bounded(stderr, "stderr", stderr_emitter, MAX_PAYLOAD_CAPTURE_BYTES)
    });
    let timed_out = child.wait_timeout(timeout)?.is_none();
    if timed_out {
        let pid = process_id.to_string();
        let mut taskkill = Command::new("taskkill.exe");
        taskkill
            .args(["/PID", &pid, "/T", "/F"])
            .creation_flags(CREATE_NO_WINDOW);
        let _ = taskkill.output();
        let _ = child.kill();
    }
    let status = child.wait()?;
    if let Some(request_id) = active_request_id.as_ref()
        && let Ok(mut active) = ACTIVE_PROCESSES
            .get_or_init(|| Mutex::new(HashMap::new()))
            .lock()
    {
        active.remove(request_id);
    }
    let (stdout, stdout_truncated) = stdout_reader
        .join()
        .map_err(|_| io::Error::other("payload stdout reader panicked"))??;
    let (stderr, stderr_truncated) = stderr_reader
        .join()
        .map_err(|_| io::Error::other("payload stderr reader panicked"))??;
    let canceled = active_request_id.as_ref().is_some_and(|request_id| {
        CANCELED_REQUESTS
            .get_or_init(|| Mutex::new(HashSet::new()))
            .lock()
            .map(|mut canceled| canceled.remove(request_id))
            .unwrap_or(false)
    });
    if canceled {
        return Err(AgentError::Canceled(
            active_request_id.unwrap_or_else(|| "unknown".to_owned()),
        ));
    }
    let termination_kind = if timed_out {
        "TIMED_OUT"
    } else if status.code().is_some() {
        "EXITED"
    } else {
        "TERMINATED"
    };
    let exit_code = status
        .code()
        .map(|code| u32::from_ne_bytes(code.to_ne_bytes()));
    let (stdout_guest_path, stderr_guest_path) =
        if let Some(request_id) = active_request_id.as_deref() {
            let outbox = Path::new(DEFAULT_ROOT).join("outbox");
            let stdout_path = outbox.join(format!("{request_id}.stdout.bin"));
            let stderr_path = outbox.join(format!("{request_id}.stderr.bin"));
            atomic_write_bytes(&stdout_path, &stdout)?;
            atomic_write_bytes(&stderr_path, &stderr)?;
            (
                Some(stdout_path.to_string_lossy().into_owned()),
                Some(stderr_path.to_string_lossy().into_owned()),
            )
        } else {
            (None, None)
        };
    let data = json!({
        "termination_kind":termination_kind,
        "timed_out":timed_out,
        "exit_code":exit_code,
        "exit_code_hex":exit_code.map(|code|format!("0x{code:08X}")),
        "process_id":process_id,
        "execution_identity":"LocalSystem",
        "working_directory":working_directory,
        "stdout_truncated":stdout_truncated,
        "stderr_truncated":stderr_truncated,
        "capture_limit_bytes_per_stream":MAX_PAYLOAD_CAPTURE_BYTES,
        "stdout_guest_path":stdout_guest_path,
        "stderr_guest_path":stderr_guest_path,
        "stdout_size_bytes":stdout.len(),
        "stderr_size_bytes":stderr.len(),
        "stdout_sha256":sha256_bytes(&stdout),
        "stderr_sha256":sha256_bytes(&stderr),
        "stdout_preview":payload_output_preview(&stdout),
        "stderr_preview":payload_output_preview(&stderr),
    });
    Ok(OperationResult {
        changed: true,
        output: None,
        reboot_required: false,
        data,
    })
}

fn payload_output_preview(value: &[u8]) -> String {
    const PREVIEW_BYTES: usize = 4 * 1024;
    String::from_utf8_lossy(&value[..value.len().min(PREVIEW_BYTES)]).into_owned()
}

fn read_stream_bounded(
    mut stream: impl Read,
    kind: &'static str,
    emitter: Option<EventEmitter>,
    limit: usize,
) -> io::Result<(Vec<u8>, bool)> {
    let mut captured = Vec::new();
    let mut truncated = false;
    let mut truncation_reported = false;
    let mut buffer = [0_u8; 8192];
    loop {
        let read = stream.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        let remaining = limit.saturating_sub(captured.len());
        let captured_now = remaining.min(read);
        captured.extend_from_slice(&buffer[..captured_now]);
        if captured_now < read {
            truncated = true;
        }
        if captured_now > 0
            && let Some(emitter) = emitter.as_ref()
        {
            let message = String::from_utf8_lossy(&buffer[..captured_now])
                .trim()
                .to_owned();
            if !message.is_empty() {
                emitter.emit(kind, &message, json!({"line":message}));
            }
        }
        if truncated
            && !truncation_reported
            && let Some(emitter) = emitter.as_ref()
        {
            emitter.emit(
                "output.truncated",
                format!("{kind} capture reached {limit} bytes"),
                json!({"stream":kind,"capture_limit_bytes":limit}),
            );
            truncation_reported = true;
        }
    }
    Ok((captured, truncated))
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

fn prepare_exchange_destination(
    project: &str,
    branch: &str,
    relative_path: &str,
    kind: &str,
    create_directories: bool,
    overwrite: bool,
) -> Result<ExchangePrepareResult, AgentError> {
    if kind == "file" && overwrite {
        return Err(AgentError::ExchangePath(
            "direct destructive prepare is disabled; verified uploads must use file.exchange.commit"
                .to_owned(),
        ));
    }
    let root = ensure_exchange_root(project, branch, true)?;
    let relative = exchange_relative_path(relative_path)?;
    let target = root.join(&relative);
    let mut changed = false;
    let mut created_directories = false;
    let replaced_existing_file = false;
    match kind {
        "file" => {
            let parent = target.parent().ok_or_else(|| {
                AgentError::ExchangePath("file destination has no parent".to_owned())
            })?;
            if ensure_directory_tree(parent, create_directories)? {
                changed = true;
                created_directories = true;
            }
            match fs::symlink_metadata(&target) {
                Ok(metadata) => {
                    reject_reparse_metadata(&target, &metadata)?;
                    if !metadata.is_file() {
                        return Err(AgentError::ExchangePath(format!(
                            "file destination is not a regular file: {}",
                            target.display()
                        )));
                    }
                    return Err(AgentError::ExchangePath(format!(
                        "upload staging destination already exists: {}",
                        target.display()
                    )));
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }
        "directory" => match fs::symlink_metadata(&target) {
            Ok(metadata) => {
                reject_reparse_metadata(&target, &metadata)?;
                if !metadata.is_dir() {
                    return Err(AgentError::ExchangePath(format!(
                        "directory destination is not a directory: {}",
                        target.display()
                    )));
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                if !create_directories {
                    return Err(AgentError::ExchangePath(format!(
                        "directory does not exist; pass --create-dirs to create it: {}",
                        target.display()
                    )));
                }
                if ensure_directory_tree(&target, true)? {
                    changed = true;
                    created_directories = true;
                }
            }
            Err(error) => return Err(error.into()),
        },
        _ => return Err(AgentError::Argument("kind")),
    }
    ensure_path_has_no_reparse(&root)?;
    ensure_existing_ancestors_have_no_reparse(&target)?;
    Ok(ExchangePrepareResult {
        exchange_root: path_string(&root)?,
        guest_path: path_string(&target)?,
        changed,
        created_directories,
        replaced_existing_file,
    })
}

fn commit_exchange_upload(
    project: &str,
    branch: &str,
    temporary_relative_path: &str,
    destination_relative_path: &str,
    expected_sha256: &str,
    expected_size_bytes: u64,
    overwrite: bool,
) -> Result<Value, AgentError> {
    if expected_sha256.len() != 64
        || !expected_sha256.bytes().all(|byte| byte.is_ascii_hexdigit())
        || expected_size_bytes > MAX_EXCHANGE_BYTES
    {
        return Err(AgentError::Argument("upload hash or size"));
    }
    let root = ensure_exchange_root(project, branch, false)?;
    let temporary_relative = exchange_relative_path(temporary_relative_path)?;
    let destination_relative = exchange_relative_path(destination_relative_path)?;
    validate_upload_temporary_path(&temporary_relative, &destination_relative)?;
    let temporary = root.join(&temporary_relative);
    let destination = root.join(&destination_relative);
    ensure_existing_ancestors_have_no_reparse(&temporary)?;
    ensure_existing_ancestors_have_no_reparse(&destination)?;
    let temporary_metadata = fs::symlink_metadata(&temporary)?;
    reject_reparse_metadata(&temporary, &temporary_metadata)?;
    if !temporary_metadata.is_file()
        || temporary_metadata.len() != expected_size_bytes
        || !sha256(&temporary)?.eq_ignore_ascii_case(expected_sha256)
    {
        return Err(AgentError::ExchangePath(
            "staged upload did not match its expected size and SHA-256".to_owned(),
        ));
    }
    let mut replaced = false;
    let mut backup = None;
    match fs::symlink_metadata(&destination) {
        Ok(metadata) => {
            reject_reparse_metadata(&destination, &metadata)?;
            if !metadata.is_file() {
                return Err(AgentError::ExchangePath(format!(
                    "upload destination is not a regular file: {}",
                    destination.display()
                )));
            }
            if !overwrite {
                return Err(AgentError::ExchangePath(format!(
                    "destination exists; pass --overwrite to replace it: {}",
                    destination.display()
                )));
            }
            let backup_path = destination.with_file_name(format!(
                ".winbranch-backup-{}-{}.tmp",
                std::process::id(),
                Utc::now().timestamp_nanos_opt().unwrap_or_default()
            ));
            if backup_path.exists() {
                return Err(AgentError::ExchangePath(
                    "upload backup path unexpectedly exists".to_owned(),
                ));
            }
            fs::rename(&destination, &backup_path)?;
            backup = Some(backup_path);
            replaced = true;
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    if let Err(error) = fs::rename(&temporary, &destination) {
        if let Some(backup) = backup.as_ref() {
            let _ = fs::rename(backup, &destination);
        }
        return Err(error.into());
    }
    if let Some(backup) = backup.as_ref() {
        fs::remove_file(backup)?;
    }
    let committed_metadata = fs::symlink_metadata(&destination)?;
    reject_reparse_metadata(&destination, &committed_metadata)?;
    let committed_sha256 = sha256(&destination)?;
    if committed_metadata.len() != expected_size_bytes
        || !committed_sha256.eq_ignore_ascii_case(expected_sha256)
    {
        return Err(AgentError::ExchangePath(
            "committed upload failed its final size and SHA-256 verification".to_owned(),
        ));
    }
    Ok(json!({
        "exchange_root": path_string(&root)?,
        "guest_path": path_string(&destination)?,
        "relative_path": destination_relative_path,
        "size_bytes": committed_metadata.len(),
        "sha256": committed_sha256,
        "replaced_existing_file": replaced,
        "commit": "verified_same_directory_rename"
    }))
}

fn abort_exchange_upload(
    project: &str,
    branch: &str,
    temporary_relative_path: &str,
) -> Result<bool, AgentError> {
    let root = ensure_exchange_root(project, branch, false)?;
    let temporary_relative = exchange_relative_path(temporary_relative_path)?;
    let name = temporary_relative
        .file_name()
        .and_then(|value| value.to_str())
        .ok_or_else(|| AgentError::ExchangePath("upload temporary name is invalid".to_owned()))?;
    if !valid_upload_temporary_name(name) {
        return Err(AgentError::ExchangePath(
            "only WinBranch upload temporary files may be aborted".to_owned(),
        ));
    }
    let temporary = root.join(temporary_relative);
    ensure_existing_ancestors_have_no_reparse(&temporary)?;
    match fs::symlink_metadata(&temporary) {
        Ok(metadata) => {
            reject_reparse_metadata(&temporary, &metadata)?;
            if !metadata.is_file() {
                return Err(AgentError::ExchangePath(
                    "upload temporary path is not a regular file".to_owned(),
                ));
            }
            fs::remove_file(temporary)?;
            Ok(true)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

fn validate_upload_temporary_path(temporary: &Path, destination: &Path) -> Result<(), AgentError> {
    let temporary_parent = temporary.parent().unwrap_or_else(|| Path::new(""));
    let destination_parent = destination.parent().unwrap_or_else(|| Path::new(""));
    let temporary_name = temporary
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or_default();
    if temporary_parent != destination_parent || !valid_upload_temporary_name(temporary_name) {
        return Err(AgentError::ExchangePath(
            "upload temporary file must use the destination directory and WinBranch name"
                .to_owned(),
        ));
    }
    Ok(())
}

fn valid_upload_temporary_name(value: &str) -> bool {
    value.starts_with(".winbranch-upload-")
        && value.ends_with(".tmp")
        && value.len() <= 96
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

fn inspect_exchange_path(
    project: &str,
    branch: &str,
    relative_path: &str,
) -> Result<ExchangeInspection, AgentError> {
    let root = ensure_exchange_root(project, branch, false)?;
    inspect_exchange_path_at(&root, relative_path)
}

fn inspect_exchange_path_at(
    root: &Path,
    relative_path: &str,
) -> Result<ExchangeInspection, AgentError> {
    let relative = exchange_relative_path(relative_path)?;
    let target = root.join(&relative);
    ensure_existing_ancestors_have_no_reparse(&target)?;
    let metadata = fs::symlink_metadata(&target)?;
    reject_reparse_metadata(&target, &metadata)?;
    if !metadata.is_file() && !metadata.is_dir() {
        return Err(AgentError::ExchangePath(format!(
            "exchange source is not a regular file or directory: {}",
            target.display()
        )));
    }
    let mut inspection = ExchangeInspection {
        exchange_root: path_string(root)?,
        guest_path: path_string(&target)?,
        requested_relative_path: relative_path.to_owned(),
        kind: if metadata.is_file() {
            "file"
        } else {
            "directory"
        },
        directories: Vec::new(),
        files: Vec::new(),
        total_size_bytes: 0,
    };
    if metadata.is_file() {
        append_exchange_file(&target, &target, &metadata, &mut inspection)?;
    } else {
        walk_exchange_directory(&target, &target, &mut inspection)?;
    }
    Ok(inspection)
}

fn exchange_path_evidence(
    project: &str,
    branch: &str,
    relative_path: &str,
) -> Result<ExchangePathEvidence, AgentError> {
    validate_exchange_identifier(project, "project")?;
    validate_exchange_identifier(branch, "branch")?;
    let root = Path::new(EXCHANGE_ROOT).join(project).join(branch);
    exchange_path_evidence_at(&root, relative_path)
}

fn exchange_path_evidence_at(
    root: &Path,
    relative_path: &str,
) -> Result<ExchangePathEvidence, AgentError> {
    let relative = exchange_relative_path(relative_path)?;
    let target = root.join(&relative);
    ensure_existing_ancestors_have_no_reparse(&target)?;
    match fs::symlink_metadata(&target) {
        Ok(metadata) => {
            reject_reparse_metadata(&target, &metadata)?;
            if metadata.is_file() {
                Ok(ExchangePathEvidence {
                    exchange_root: path_string(root)?,
                    guest_path: path_string(&target)?,
                    requested_relative_path: relative_path.to_owned(),
                    exists: true,
                    kind: Some("file"),
                    size_bytes: Some(metadata.len()),
                    sha256: Some(sha256(&target)?),
                    inspection: None,
                })
            } else if metadata.is_dir() {
                let inspection = inspect_exchange_path_at(root, relative_path)?;
                Ok(ExchangePathEvidence {
                    exchange_root: path_string(root)?,
                    guest_path: path_string(&target)?,
                    requested_relative_path: relative_path.to_owned(),
                    exists: true,
                    kind: Some("directory"),
                    size_bytes: Some(inspection.total_size_bytes),
                    sha256: None,
                    inspection: Some(inspection),
                })
            } else {
                Err(AgentError::ExchangePath(format!(
                    "exchange evidence target is not a regular file or directory: {}",
                    target.display()
                )))
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(ExchangePathEvidence {
            exchange_root: path_string(root)?,
            guest_path: path_string(&target)?,
            requested_relative_path: relative_path.to_owned(),
            exists: false,
            kind: None,
            size_bytes: None,
            sha256: None,
            inspection: None,
        }),
        Err(error) => Err(error.into()),
    }
}

fn walk_exchange_directory(
    source_root: &Path,
    directory: &Path,
    inspection: &mut ExchangeInspection,
) -> Result<(), AgentError> {
    let metadata = fs::symlink_metadata(directory)?;
    reject_reparse_metadata(directory, &metadata)?;
    if !metadata.is_dir() {
        return Err(AgentError::ExchangePath(format!(
            "expected an exchange directory: {}",
            directory.display()
        )));
    }
    if inspection.directories.len() + inspection.files.len() >= MAX_EXCHANGE_FILES {
        return Err(AgentError::ExchangePath(format!(
            "exchange tree exceeds the {MAX_EXCHANGE_FILES} entry safety limit"
        )));
    }
    inspection
        .directories
        .push(exchange_manifest_relative(source_root, directory)?);
    let mut entries = fs::read_dir(directory)?.collect::<Result<Vec<_>, _>>()?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let path = entry.path();
        let metadata = fs::symlink_metadata(&path)?;
        reject_reparse_metadata(&path, &metadata)?;
        if metadata.is_dir() {
            walk_exchange_directory(source_root, &path, inspection)?;
        } else if metadata.is_file() {
            append_exchange_file(source_root, &path, &metadata, inspection)?;
        } else {
            return Err(AgentError::ExchangePath(format!(
                "unsupported filesystem entry in exchange tree: {}",
                path.display()
            )));
        }
    }
    Ok(())
}

fn append_exchange_file(
    source_root: &Path,
    path: &Path,
    metadata: &fs::Metadata,
    inspection: &mut ExchangeInspection,
) -> Result<(), AgentError> {
    if inspection.directories.len() + inspection.files.len() >= MAX_EXCHANGE_FILES {
        return Err(AgentError::ExchangePath(format!(
            "exchange tree exceeds the {MAX_EXCHANGE_FILES} entry safety limit"
        )));
    }
    inspection.total_size_bytes = inspection
        .total_size_bytes
        .checked_add(metadata.len())
        .ok_or_else(|| AgentError::ExchangePath("exchange byte count overflow".to_owned()))?;
    if inspection.total_size_bytes > MAX_EXCHANGE_BYTES {
        return Err(AgentError::ExchangePath(format!(
            "exchange tree exceeds the {MAX_EXCHANGE_BYTES} byte safety limit"
        )));
    }
    inspection.files.push(ExchangeFileEntry {
        relative_path: exchange_manifest_relative(source_root, path)?,
        guest_path: path_string(path)?,
        size_bytes: metadata.len(),
        sha256: sha256(path)?,
        modified_at: metadata
            .modified()
            .ok()
            .map(chrono::DateTime::<Utc>::from)
            .map(|value| value.to_rfc3339()),
    });
    Ok(())
}

fn payload_manifest_from_inspection(inspection: &ExchangeInspection) -> Result<Value, AgentError> {
    if inspection.kind != "directory" || inspection.files.is_empty() {
        return Err(AgentError::ExchangePath(
            "payload root must be a non-empty directory".to_owned(),
        ));
    }
    let mut files = inspection
        .files
        .iter()
        .map(|file| {
            Ok(json!({
                "relative_path":exchange_relative_path(&file.relative_path)?
                    .to_string_lossy()
                    .replace('\\', "/"),
                "size_bytes":file.size_bytes,
                "sha256":file.sha256.to_ascii_lowercase(),
            }))
        })
        .collect::<Result<Vec<_>, AgentError>>()?;
    files.sort_by(|left, right| {
        left.get("relative_path")
            .and_then(Value::as_str)
            .cmp(&right.get("relative_path").and_then(Value::as_str))
    });
    Ok(json!({"schema_version":1,"files":files}))
}

fn delete_payload_tree_at(
    exchange_root: &Path,
    payload_relative_path: &str,
    expected_manifest: &Value,
) -> Result<(bool, Option<Value>), AgentError> {
    let payload_path = exchange_root.join(exchange_relative_path(payload_relative_path)?);
    ensure_existing_ancestors_have_no_reparse(&payload_path)?;
    match fs::symlink_metadata(&payload_path) {
        Ok(_) => {
            let inspection = inspect_exchange_path_at(exchange_root, payload_relative_path)?;
            let actual_manifest = payload_manifest_from_inspection(&inspection)?;
            if &actual_manifest != expected_manifest {
                return Err(AgentError::ExchangePath(
                    "payload manifest changed; refusing deletion".to_owned(),
                ));
            }
            remove_exchange_tree_verified(&payload_path)?;
            Ok((true, Some(actual_manifest)))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok((false, None)),
        Err(error) => Err(error.into()),
    }
}

fn remove_exchange_tree_verified(path: &Path) -> Result<(), AgentError> {
    let metadata = fs::symlink_metadata(path)?;
    reject_reparse_metadata(path, &metadata)?;
    if metadata.is_file() {
        fs::remove_file(path)?;
        return Ok(());
    }
    if !metadata.is_dir() {
        return Err(AgentError::ExchangePath(format!(
            "payload delete target is not a regular file or directory: {}",
            path.display()
        )));
    }
    let mut children = fs::read_dir(path)?
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .map(|entry| entry.path())
        .collect::<Vec<_>>();
    children.sort();
    for child in children {
        remove_exchange_tree_verified(&child)?;
    }
    let metadata = fs::symlink_metadata(path)?;
    reject_reparse_metadata(path, &metadata)?;
    if !metadata.is_dir() {
        return Err(AgentError::ExchangePath(format!(
            "payload directory changed during deletion: {}",
            path.display()
        )));
    }
    fs::remove_dir(path)?;
    Ok(())
}

fn ensure_exchange_root(project: &str, branch: &str, create: bool) -> Result<PathBuf, AgentError> {
    validate_exchange_identifier(project, "project")?;
    validate_exchange_identifier(branch, "branch")?;
    let root = Path::new(EXCHANGE_ROOT).join(project).join(branch);
    if create {
        ensure_directory_tree(&root, true)?;
    } else {
        let metadata = fs::symlink_metadata(&root)?;
        reject_reparse_metadata(&root, &metadata)?;
        if !metadata.is_dir() {
            return Err(AgentError::ExchangePath(format!(
                "exchange root is not a directory: {}",
                root.display()
            )));
        }
    }
    ensure_path_has_no_reparse(&root)?;
    Ok(root)
}

fn ensure_directory_tree(path: &Path, create: bool) -> Result<bool, AgentError> {
    let mut current = PathBuf::new();
    let mut changed = false;
    for component in path.components() {
        current.push(component.as_os_str());
        match fs::symlink_metadata(&current) {
            Ok(metadata) => {
                reject_reparse_metadata(&current, &metadata)?;
                if !metadata.is_dir() {
                    return Err(AgentError::ExchangePath(format!(
                        "path component is not a directory: {}",
                        current.display()
                    )));
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound && create => {
                fs::create_dir(&current)?;
                let metadata = fs::symlink_metadata(&current)?;
                reject_reparse_metadata(&current, &metadata)?;
                changed = true;
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Err(AgentError::ExchangePath(format!(
                    "directory does not exist and creation is disabled: {}",
                    current.display()
                )));
            }
            Err(error) => return Err(error.into()),
        }
    }
    Ok(changed)
}

fn ensure_path_has_no_reparse(path: &Path) -> Result<(), AgentError> {
    let mut current = PathBuf::new();
    for component in path.components() {
        current.push(component.as_os_str());
        let metadata = fs::symlink_metadata(&current)?;
        reject_reparse_metadata(&current, &metadata)?;
    }
    Ok(())
}

fn ensure_existing_ancestors_have_no_reparse(path: &Path) -> Result<(), AgentError> {
    let mut current = PathBuf::new();
    for component in path.components() {
        current.push(component.as_os_str());
        match fs::symlink_metadata(&current) {
            Ok(metadata) => reject_reparse_metadata(&current, &metadata)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => break,
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

fn reject_reparse_metadata(path: &Path, metadata: &fs::Metadata) -> Result<(), AgentError> {
    #[cfg(windows)]
    let is_reparse = metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0;
    #[cfg(not(windows))]
    let is_reparse = metadata.file_type().is_symlink();
    if is_reparse || metadata.file_type().is_symlink() {
        return Err(AgentError::ExchangePath(format!(
            "reparse points and symbolic links are not allowed: {}",
            path.display()
        )));
    }
    Ok(())
}

fn exchange_relative_path(value: &str) -> Result<PathBuf, AgentError> {
    if value.is_empty() || value.len() > 1024 || value.starts_with(['\\', '/']) {
        return Err(AgentError::ExchangePath(
            "path must be a non-empty relative guest path".to_owned(),
        ));
    }
    let parts = value.split(['\\', '/']).collect::<Vec<_>>();
    if parts.is_empty() || parts.len() > 32 || parts.iter().any(|part| !valid_exchange_name(part)) {
        return Err(AgentError::ExchangePath(format!(
            "path contains an unsafe Windows component: {value:?}"
        )));
    }
    let mut result = PathBuf::new();
    for part in parts {
        result.push(part);
    }
    Ok(result)
}

fn valid_exchange_name(value: &str) -> bool {
    if value.is_empty()
        || value == "."
        || value == ".."
        || value.len() > 240
        || value.ends_with([' ', '.'])
        || value
            .chars()
            .any(|character| character.is_control() || r#"<>:"/\|?*"#.contains(character))
    {
        return false;
    }
    let stem = value
        .split('.')
        .next()
        .unwrap_or_default()
        .to_ascii_uppercase();
    !matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        && !(stem.len() == 4
            && (stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.as_bytes()[3].is_ascii_digit()
            && stem.as_bytes()[3] != b'0')
}

fn validate_exchange_identifier(value: &str, field: &'static str) -> Result<(), AgentError> {
    if value.is_empty()
        || value.len() > 128
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err(AgentError::Argument(field));
    }
    Ok(())
}

fn exchange_manifest_relative(root: &Path, path: &Path) -> Result<String, AgentError> {
    let relative = path
        .strip_prefix(root)
        .map_err(|_| AgentError::ExchangePath("manifest path escaped exchange root".to_owned()))?;
    Ok(relative.to_string_lossy().replace('\\', "/"))
}

fn path_string(path: &Path) -> Result<String, AgentError> {
    path.to_str()
        .map(str::to_owned)
        .ok_or_else(|| AgentError::ExchangePath("path is not valid Unicode".to_owned()))
}

fn required_string(args: &Value, field: &'static str) -> Result<String, AgentError> {
    args.get(field)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .ok_or(AgentError::Argument(field))
}

fn required_bool(args: &Value, field: &'static str) -> Result<bool, AgentError> {
    args.get(field)
        .and_then(Value::as_bool)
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

fn valid_tls_server_name(value: &str) -> bool {
    value == "agent.winbranch.internal"
}

fn read_staged_control_asset(path: &str, expected_sha256: &str) -> Result<Vec<u8>, AgentError> {
    let staged = fs::canonicalize(path)?;
    let bootstrap = fs::canonicalize(Path::new(DEFAULT_ROOT).join("bootstrap"))?;
    if staged.parent() != Some(bootstrap.as_path()) || !staged.is_file() {
        return Err(AgentError::Argument("staged TLS asset path"));
    }
    let body = fs::read(staged)?;
    if body.is_empty() || body.len() > 1024 * 1024 {
        return Err(AgentError::Argument("staged TLS asset size"));
    }
    if !sha256_bytes(&body).eq_ignore_ascii_case(expected_sha256) {
        return Err(AgentError::Argument("staged TLS asset SHA-256"));
    }
    Ok(body)
}

fn atomic_write_bytes(path: &Path, value: &[u8]) -> Result<(), AgentError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let temporary = path.with_extension(format!(
        "{}.tmp",
        Utc::now().timestamp_nanos_opt().unwrap_or_default()
    ));
    fs::write(&temporary, value)?;
    fs::rename(temporary, path)?;
    Ok(())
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
        AgentError::Canceled(_) => "OPERATION_CANCELED",
        AgentError::ExchangePath(_) => "EXCHANGE_PATH_POLICY",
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
    use std::io::Cursor;

    #[test]
    fn payload_capture_is_bounded_while_the_stream_is_drained() {
        let (captured, truncated) =
            read_stream_bounded(Cursor::new(b"first\nsecond\n"), "stdout", None, 8).unwrap();
        assert_eq!(captured, b"first\nse");
        assert!(truncated);
    }

    #[cfg(windows)]
    #[test]
    fn payload_direct_result_preserves_raw_hash_size_and_preview_newlines() {
        let result = run_payload_with_timeout(
            Path::new(r"C:\Windows\System32\cmd.exe"),
            &[
                "/d".to_owned(),
                "/c".to_owned(),
                "echo first&echo second".to_owned(),
            ],
            Duration::from_secs(10),
            None,
        )
        .unwrap();
        assert!(result.output.is_none());
        assert_eq!(result.data["exit_code"], 0);
        let stdout = result.data["stdout_preview"].as_str().unwrap();
        assert!(stdout.contains("first\r\nsecond"));
        assert!(stdout.ends_with("\r\n"));
        assert_eq!(
            result.data["stdout_size_bytes"].as_u64().unwrap(),
            stdout.len() as u64
        );
        assert_eq!(
            result.data["stdout_sha256"].as_str().unwrap(),
            sha256_bytes(stdout.as_bytes())
        );
    }

    #[test]
    fn payload_run_is_a_direct_exact_file_operation_not_powershell_policy() {
        let source = include_str!("main.rs");
        let start = source.find("\"payload.run\" =>").unwrap();
        let end = source[start..].find("\"artifact.stage\"").unwrap() + start;
        let implementation = &source[start..end];
        assert!(implementation.contains("ensure_exchange_root"));
        assert!(implementation.contains("ensure_path_has_no_reparse"));
        assert!(implementation.contains("payload entry SHA-256 mismatch"));
        assert!(implementation.contains("run_payload_with_timeout"));
        assert!(!implementation.contains("powershell_with_timeout"));
    }

    #[test]
    fn payload_delete_is_manifest_bound_and_uses_verified_leaf_first_removal() {
        let source = include_str!("main.rs");
        let start = source.find("\"payload.delete\" =>").unwrap();
        let end = source[start..].find("\"artifact.stage\"").unwrap() + start;
        let implementation = &source[start..end];
        assert!(implementation.contains("delete_payload_tree_at"));
        assert!(source.contains("payload_manifest_from_inspection"));
        assert!(source.contains("payload manifest changed; refusing deletion"));

        let directory = tempfile::tempdir().unwrap();
        let payload = directory.path().join("payloads").join("payload-test");
        fs::create_dir_all(payload.join("nested")).unwrap();
        fs::write(payload.join("one.bin"), b"one").unwrap();
        fs::write(payload.join("nested").join("two.bin"), b"two").unwrap();
        let inspection =
            inspect_exchange_path_at(directory.path(), "payloads/payload-test").unwrap();
        let manifest = payload_manifest_from_inspection(&inspection).unwrap();
        let (removed, actual) =
            delete_payload_tree_at(directory.path(), "payloads/payload-test", &manifest).unwrap();
        assert!(removed);
        assert_eq!(actual, Some(manifest.clone()));
        assert!(!payload.exists());
        let (removed, actual) =
            delete_payload_tree_at(directory.path(), "payloads/payload-test", &manifest).unwrap();
        assert!(!removed);
        assert_eq!(actual, None);
        assert!(directory.path().exists());
    }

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
    fn branch_powershell_blocks_state_breaking_commands_and_allows_read_only_bcdedit() {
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
        assert!(implementation.contains("/enum"));
        assert!(implementation.contains("/dbgsettings"));
        assert!(implementation.contains("$text-notmatch$enum-and$text-notmatch$settings"));
        assert!(!implementation.contains("dbgsettings net"));
        assert!(implementation.contains("$blocked-contains$leaf"));
    }

    #[test]
    fn exchange_paths_are_relative_and_windows_safe() {
        assert_eq!(
            exchange_relative_path(r"reports\nested\result.bin").unwrap(),
            PathBuf::from("reports").join("nested").join("result.bin")
        );
        for rejected in [
            r"C:\Windows\System32\config\SAM",
            r"..\escape.bin",
            r"reports\..\escape.bin",
            r"reports\CON.txt",
            r"reports\bad:name.txt",
            r"reports\trailing. ",
            r"\\server\share\file",
        ] {
            assert!(exchange_relative_path(rejected).is_err(), "{rejected}");
        }
    }

    #[test]
    fn exchange_operations_derive_paths_below_a_fixed_agent_root() {
        let source = include_str!("main.rs");
        let prepare = source.find("\"file.exchange.prepare\"").unwrap();
        let driver = source[prepare..].find("\"driver.install\"").unwrap() + prepare;
        let implementation = &source[prepare..driver];
        assert!(implementation.contains("prepare_exchange_destination"));
        assert!(implementation.contains("inspect_exchange_path"));
        assert!(implementation.contains("commit_exchange_upload"));
        assert!(implementation.contains("abort_exchange_upload"));
        assert!(source.contains(r#"C:\ProgramData\WinBranch\exchange"#));
        assert!(source.contains("FILE_ATTRIBUTE_REPARSE_POINT"));
        assert!(valid_upload_temporary_name(
            ".winbranch-upload-0123456789abcdef.tmp"
        ));
        assert!(!valid_upload_temporary_name("user-file.tmp"));
    }

    #[test]
    fn overwrite_evidence_is_read_only_and_content_bound() {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().join("exchange");
        fs::create_dir_all(root.join("folder")).unwrap();
        fs::write(root.join("folder").join("sample.bin"), b"before").unwrap();

        let first = exchange_path_evidence_at(&root, "folder/sample.bin").unwrap();
        assert!(first.exists);
        assert_eq!(first.kind, Some("file"));
        assert_eq!(first.size_bytes, Some(6));
        let first_hash = first.sha256.unwrap();

        fs::write(root.join("folder").join("sample.bin"), b"after").unwrap();
        let second = exchange_path_evidence_at(&root, "folder/sample.bin").unwrap();
        assert_ne!(second.sha256.as_deref(), Some(first_hash.as_str()));

        let directory = exchange_path_evidence_at(&root, "folder").unwrap();
        assert_eq!(directory.kind, Some("directory"));
        let inspection = directory.inspection.unwrap();
        assert_eq!(inspection.files.len(), 1);
        assert_eq!(inspection.total_size_bytes, 5);

        let missing = exchange_path_evidence_at(&root, "folder/missing.bin").unwrap();
        assert!(!missing.exists);
        assert_eq!(missing.kind, None);
        assert!(!root.join("folder").join("missing.bin").exists());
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
    fn interactive_recovery_ui_is_suppressed_without_removing_winre() {
        let source = include_str!("main.rs");
        let start = source.find("\"boot.recovery.suppress\"").unwrap();
        let end = source[start..].find("\"update.search\"").unwrap() + start;
        let implementation = &source[start..end];
        assert!(implementation.contains("recoveryenabled"));
        assert!(implementation.contains("IgnoreAllFailures"));
        assert!(implementation.contains("displaybootmenu"));
        assert!(implementation.contains("timeout"));
        assert!(implementation.contains("recovery_ui_suppressed"));
        assert!(!implementation.contains("reagentc"));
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
        assert!(source.contains("WebPkiClientVerifier"));
        assert!(source.contains("mutual_tls"));
        assert!(source.contains("client certificate"));
        assert!(source.contains("ca_certificate_sha256"));
        assert!(source.contains("encrypted\": true"));
    }

    #[test]
    fn tcp_jobs_have_persistent_journal_replay_and_cancel_states() {
        let source = include_str!("main.rs");
        assert!(source.contains("control.replay"));
        assert!(source.contains("replay_tcp_journal"));
        assert!(source.contains("stream.set_nonblocking(false)"));
        assert!(source.contains("control.journal.status"));
        assert!(source.contains("\"CANCELED\""));
        assert!(source.contains("events.jsonl"));
        assert!(source.contains("result.json"));
        assert!(source.contains("CANCEL_REQUESTED"));
        assert!(source.contains("SESSION_LOST_AGENT_RESTART"));
        assert!(source.contains("OPERATION_CANCELED"));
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
        assert!(download_implementation.contains("dl\\.delivery\\.mp\\.microsoft\\.com"));
        assert!(!download_implementation.contains("Invoke-WebRequest"));
    }
}
