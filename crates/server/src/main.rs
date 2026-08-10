use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    env,
    fs::{self, OpenOptions},
    io::{Read, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    sync::Arc,
    thread,
    time::{Duration, Instant},
};
use uuid::Uuid;
use winbranch_api::{ApiRequest, ApiResponse, ApiRouter};
use winbranch_application::{
    ApplicationRuntime, ControlExecutorConfig, ControlPlane, DaemonLease, HostProcessContext,
    HypervisorProviderRegistration, detect_host_process_context,
};

const MAX_HEADER_BYTES: usize = 32 * 1024;
const MAX_BODY_BYTES: usize = 1024 * 1024;
const VIRTUALBOX_PROVIDER: HypervisorProviderRegistration = HypervisorProviderRegistration::new(
    "virtualbox",
    "virtualbox-control",
    "NON_ELEVATED_ONLY: ISO, VM, Guest Control, NAT NIC1, and serial UART commands",
    winbranch_vbox_backend::connect_default_backend,
    validate_virtualbox_host_context,
);
const REGISTERED_PROVIDERS: &[HypervisorProviderRegistration] = &[VIRTUALBOX_PROVIDER];

fn main() {
    if let Err(error) = run() {
        eprintln!("winbranch-api: {error:#}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let config = ServerConfig::parse()?;
    let provider = registered_provider(&config.hypervisor_provider)?;
    let host = detect_host_process_context()?;
    provider.validate_host_context(&host)?;
    let _mutex = ProcessMutex::acquire(&host.user_sid)?;
    let token = load_or_create_token(&config.token_path, &host.user_sid)?;
    let runtime = ApplicationRuntime {
        workspace: config.workspace.clone(),
        state_path: config.state_path.clone(),
        hypervisor_provider: provider,
        host_context_factory: detect_host_process_context,
    };
    runtime.bind_hypervisor_provider()?;
    let control = ControlPlane::start(
        runtime,
        ControlExecutorConfig {
            queue_capacity: config.queue_capacity,
            operation_deadline: config.operation_deadline,
            ..ControlExecutorConfig::default()
        },
    );
    let (lease, _) = DaemonLease::claim(
        &config.state_path,
        "control-plane",
        &control.status().worker_epoch,
        &host.user_sid,
    )?;
    let router = Arc::new(ApiRouter::new(control, token).map_err(anyhow::Error::msg)?);
    let listener = TcpListener::bind(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        config.port,
    ))
    .with_context(|| format!("failed to bind loopback port {}", config.port))?;
    listener.set_nonblocking(true)?;
    lease.update("READY")?;
    write_runtime_file(&config.runtime_path, listener.local_addr()?.port())?;
    let mut lease_status = "READY";
    let mut last_lease_heartbeat = Instant::now();

    while !router.shutdown_requested() {
        if lease_status == "READY" && !router.control_plane().status().accepting {
            lease.update("DRAINING")?;
            lease_status = "DRAINING";
            last_lease_heartbeat = Instant::now();
        } else if last_lease_heartbeat.elapsed() >= Duration::from_secs(5) {
            lease.update(lease_status)?;
            last_lease_heartbeat = Instant::now();
        }
        match listener.accept() {
            Ok((stream, peer)) => {
                if !peer.ip().is_loopback() {
                    continue;
                }
                let router = Arc::clone(&router);
                thread::spawn(move || {
                    let _ = serve_connection(stream, &router);
                });
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(25));
            }
            Err(error) => return Err(error.into()),
        }
    }
    if lease_status != "DRAINING" {
        lease.update("DRAINING")?;
    }
    drop(listener);
    lease.update("STOPPED")?;
    let _ = fs::remove_file(&config.runtime_path);
    Ok(())
}

fn registered_provider(provider_id: &str) -> Result<HypervisorProviderRegistration> {
    REGISTERED_PROVIDERS
        .iter()
        .copied()
        .find(|provider| provider.provider_id() == provider_id)
        .ok_or_else(|| {
            let available = REGISTERED_PROVIDERS
                .iter()
                .map(|provider| provider.provider_id())
                .collect::<Vec<_>>()
                .join(", ");
            anyhow::anyhow!(
                "HYPERVISOR_PROVIDER_NOT_REGISTERED: provider {provider_id:?} is not installed; registered providers: {available}"
            )
        })
}

fn validate_virtualbox_host_context(context: &HostProcessContext) -> Result<()> {
    if context.elevated || context.integrity_rid != 0x2000 {
        bail!(
            "PRIVILEGE_MISMATCH: VirtualBox control must run from a normal non-administrator PowerShell (expected medium integrity, current {} integrity for {}). Administrator terminals may create a separate VBoxSVC session and are intentionally rejected",
            context.integrity_level,
            context.username
        );
    }
    Ok(())
}

fn serve_connection(mut stream: TcpStream, router: &ApiRouter) -> Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(15)))?;
    stream.set_write_timeout(Some(Duration::from_secs(15)))?;
    let request = read_request(&mut stream)?;
    let response = router.handle(request);
    write_response(&mut stream, response)
}

fn read_request(stream: &mut TcpStream) -> Result<ApiRequest> {
    let mut bytes = Vec::with_capacity(4096);
    let mut buffer = [0_u8; 4096];
    let header_end = loop {
        let read = stream.read(&mut buffer)?;
        if read == 0 {
            bail!("connection closed before the HTTP request was complete");
        }
        bytes.extend_from_slice(&buffer[..read]);
        if bytes.len() > MAX_HEADER_BYTES {
            bail!("HTTP request headers exceed {MAX_HEADER_BYTES} bytes");
        }
        if let Some(index) = find_bytes(&bytes, b"\r\n\r\n") {
            break index + 4;
        }
    };
    let header_text = std::str::from_utf8(&bytes[..header_end])?;
    let mut lines = header_text.split("\r\n");
    let request_line = lines.next().context("HTTP request line is missing")?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next().context("HTTP method is missing")?.to_owned();
    let target = parts.next().context("HTTP target is missing")?.to_owned();
    let version = parts.next().context("HTTP version is missing")?;
    if version != "HTTP/1.1" {
        bail!("only HTTP/1.1 is supported");
    }
    let mut headers = BTreeMap::new();
    for line in lines.filter(|line| !line.is_empty()) {
        let (name, value) = line.split_once(':').context("malformed HTTP header")?;
        headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_owned());
    }
    let content_length = headers
        .get("content-length")
        .map(|value| value.parse::<usize>())
        .transpose()?
        .unwrap_or(0);
    if content_length > MAX_BODY_BYTES {
        bail!("HTTP request body exceeds {MAX_BODY_BYTES} bytes");
    }
    while bytes.len() - header_end < content_length {
        let read = stream.read(&mut buffer)?;
        if read == 0 {
            bail!("connection closed before the HTTP body was complete");
        }
        bytes.extend_from_slice(&buffer[..read]);
    }
    Ok(ApiRequest {
        method,
        target,
        headers,
        body: bytes[header_end..header_end + content_length].to_vec(),
    })
}

fn write_response(stream: &mut TcpStream, response: ApiResponse) -> Result<()> {
    let mut headers = response.headers;
    headers.insert("content-length".to_owned(), response.body.len().to_string());
    headers.insert("connection".to_owned(), "close".to_owned());
    write!(
        stream,
        "HTTP/1.1 {} {}\r\n",
        response.status,
        reason(response.status)
    )?;
    for (name, value) in headers {
        write!(stream, "{name}: {value}\r\n")?;
    }
    write!(stream, "\r\n")?;
    stream.write_all(&response.body)?;
    stream.flush()?;
    Ok(())
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        409 => "Conflict",
        412 => "Precondition Failed",
        422 => "Unprocessable Entity",
        429 => "Too Many Requests",
        503 => "Service Unavailable",
        _ => "Error",
    }
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

struct ServerConfig {
    workspace: PathBuf,
    state_path: PathBuf,
    token_path: PathBuf,
    runtime_path: PathBuf,
    port: u16,
    queue_capacity: usize,
    operation_deadline: Duration,
    hypervisor_provider: String,
}

impl ServerConfig {
    fn parse() -> Result<Self> {
        let mut workspace = env::current_dir()?;
        let mut state_path = None;
        let mut token_path = None;
        let mut port = 49_130;
        let mut queue_capacity = 64;
        let mut operation_deadline = Duration::from_secs(6 * 60 * 60);
        let mut hypervisor_provider =
            env::var("WINBRANCH_HYPERVISOR_PROVIDER").unwrap_or_else(|_| "virtualbox".to_owned());
        let mut args = env::args().skip(1);
        while let Some(argument) = args.next() {
            match argument.as_str() {
                "--workspace" => {
                    workspace = PathBuf::from(args.next().context("--workspace requires a path")?)
                }
                "--state-db" => {
                    state_path = Some(PathBuf::from(
                        args.next().context("--state-db requires a path")?,
                    ))
                }
                "--token-file" => {
                    token_path = Some(PathBuf::from(
                        args.next().context("--token-file requires a path")?,
                    ))
                }
                "--port" => port = args.next().context("--port requires a value")?.parse()?,
                "--queue-capacity" => {
                    queue_capacity = args
                        .next()
                        .context("--queue-capacity requires a value")?
                        .parse()?
                }
                "--operation-deadline-seconds" => {
                    let seconds = args
                        .next()
                        .context("--operation-deadline-seconds requires a value")?
                        .parse::<u64>()?;
                    if seconds == 0 {
                        bail!("--operation-deadline-seconds must be positive")
                    }
                    operation_deadline = Duration::from_secs(seconds);
                }
                "--hypervisor-provider" => {
                    hypervisor_provider = args
                        .next()
                        .context("--hypervisor-provider requires a provider id")?
                }
                "--help" | "-h" => {
                    println!(
                        "winbranch-api [--workspace PATH] [--state-db PATH] [--token-file PATH] [--port PORT] [--queue-capacity N] [--operation-deadline-seconds N] [--hypervisor-provider PROVIDER]"
                    );
                    std::process::exit(0);
                }
                "--version" | "-V" => {
                    println!("winbranch-api {}", env!("CARGO_PKG_VERSION"));
                    std::process::exit(0);
                }
                _ => bail!("unknown argument {argument:?}"),
            }
        }
        workspace = absolute(&workspace)?;
        let state_path = resolve(
            &workspace,
            state_path.unwrap_or_else(|| PathBuf::from("state/winbranch.db")),
        )?;
        let local_root = env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| workspace.join("state"))
            .join("WinBranch");
        let token_path = token_path.unwrap_or_else(|| local_root.join("principal.token"));
        let runtime_path = local_root.join("runtime");
        Ok(Self {
            workspace,
            state_path,
            token_path,
            runtime_path,
            port,
            queue_capacity,
            operation_deadline,
            hypervisor_provider,
        })
    }
}

fn absolute(path: &Path) -> Result<PathBuf> {
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        Ok(env::current_dir()?.join(path))
    }
}

fn resolve(workspace: &Path, path: PathBuf) -> Result<PathBuf> {
    if path.is_absolute() {
        Ok(path)
    } else {
        Ok(workspace.join(path))
    }
}

fn load_or_create_token(path: &Path, sid: &str) -> Result<String> {
    if let Ok(token) = fs::read_to_string(path) {
        let token = token.trim().to_owned();
        if token.len() < 32 {
            bail!("local principal token file is invalid")
        }
        restrict_token_acl(path, sid)?;
        return Ok(token);
    }
    fs::create_dir_all(path.parent().context("token path has no parent")?)?;
    let token = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    file.write_all(token.as_bytes())?;
    file.sync_all()?;
    restrict_token_acl(path, sid)?;
    Ok(token)
}

#[cfg(windows)]
fn restrict_token_acl(path: &Path, sid: &str) -> Result<()> {
    let grant = format!("*{sid}:(R,W)");
    let status = std::process::Command::new("icacls.exe")
        .arg(path)
        .args(["/inheritance:r", "/grant:r", &grant, "/c"])
        .status()?;
    if !status.success() {
        bail!("failed to restrict the local principal token ACL")
    }
    Ok(())
}

#[cfg(not(windows))]
fn restrict_token_acl(_path: &Path, _sid: &str) -> Result<()> {
    Ok(())
}

fn write_runtime_file(path: &Path, port: u16) -> Result<()> {
    fs::create_dir_all(path.parent().context("runtime path has no parent")?)?;
    fs::write(path, format!("pid={}\nport={}\n", std::process::id(), port))?;
    Ok(())
}

#[cfg(windows)]
struct ProcessMutex(windows_sys::Win32::Foundation::HANDLE);

#[cfg(windows)]
impl ProcessMutex {
    fn acquire(sid: &str) -> Result<Self> {
        use windows_sys::Win32::{
            Foundation::{CloseHandle, ERROR_ALREADY_EXISTS, GetLastError},
            System::Threading::CreateMutexW,
        };
        let suffix = hex::encode(Sha256::digest(sid.as_bytes()));
        let mut name = format!("Local\\WinBranchApi-{}", &suffix[..24])
            .encode_utf16()
            .collect::<Vec<_>>();
        name.push(0);
        let handle = unsafe { CreateMutexW(std::ptr::null(), 0, name.as_ptr()) };
        if handle.is_null() {
            bail!("failed to create the per-user control mutex")
        }
        if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
            unsafe { CloseHandle(handle) };
            bail!("DAEMON_ALREADY_RUNNING: the per-user control mutex is already held");
        }
        Ok(Self(handle))
    }
}

#[cfg(windows)]
impl Drop for ProcessMutex {
    fn drop(&mut self) {
        unsafe { windows_sys::Win32::Foundation::CloseHandle(self.0) };
    }
}

#[cfg(not(windows))]
struct ProcessMutex;

#[cfg(not(windows))]
impl ProcessMutex {
    fn acquire(_sid: &str) -> Result<Self> {
        Ok(Self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host(integrity_rid: u32, elevated: bool) -> HostProcessContext {
        HostProcessContext {
            username: "test-user".to_owned(),
            user_sid: "S-1-5-21-test".to_owned(),
            integrity_level: if elevated { "high" } else { "medium" }.to_owned(),
            integrity_rid,
            elevated,
            process_started_at: 1,
        }
    }

    #[test]
    fn provider_catalog_contains_only_the_shipping_virtualbox_adapter() {
        let provider = registered_provider("virtualbox").unwrap();
        assert_eq!(provider.provider_id(), "virtualbox");
        assert_eq!(provider.execution_scope(), "virtualbox-control");
        assert!(registered_provider("hyper-v").is_err());
        assert!(registered_provider("vmware-workstation").is_err());
    }

    #[test]
    fn virtualbox_registration_owns_its_process_security_policy() {
        let provider = registered_provider("virtualbox").unwrap();
        assert!(provider.validate_host_context(&host(0x2000, false)).is_ok());
        assert!(provider.validate_host_context(&host(0x3000, true)).is_err());
    }
}
