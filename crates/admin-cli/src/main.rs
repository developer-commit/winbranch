use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use serde_json::Value;
use std::{
    env, fs,
    io::{Read, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream},
    path::{Path, PathBuf},
    process::Command,
    thread,
    time::{Duration, Instant},
};

#[derive(Debug, Parser)]
#[command(
    name = "winbranchctl",
    version,
    about = "Operate the per-user WinBranch API daemon"
)]
struct Cli {
    #[arg(long, global = true, default_value = ".")]
    workspace: PathBuf,
    #[arg(long, global = true, default_value = "state/winbranch.db")]
    state_db: PathBuf,
    #[arg(long, global = true, default_value_t = 49_130)]
    port: u16,
    #[arg(long, global = true)]
    token_file: Option<PathBuf>,
    #[command(subcommand)]
    command: AdminCommand,
}

#[derive(Debug, Subcommand)]
enum AdminCommand {
    Install,
    Uninstall,
    Start,
    Stop {
        #[arg(long, default_value_t = 30)]
        drain_timeout: u64,
    },
    Restart {
        #[arg(long, default_value_t = 30)]
        drain_timeout: u64,
    },
    Status,
    Health,
    Version,
    Config {
        #[command(subcommand)]
        command: ConfigCommand,
    },
    Logs {
        #[arg(long)]
        follow: bool,
    },
}

#[derive(Debug, Subcommand)]
enum ConfigCommand {
    Check,
}

fn main() {
    if let Err(error) = run() {
        eprintln!("winbranchctl: {error:#}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    let config = Config::from_cli(&cli)?;
    match cli.command {
        AdminCommand::Install => install(&config),
        AdminCommand::Uninstall => uninstall(),
        AdminCommand::Start => start(&config),
        AdminCommand::Stop { drain_timeout } => stop(&config, drain_timeout),
        AdminCommand::Restart { drain_timeout } => {
            if config.runtime_path.exists() {
                stop(&config, drain_timeout)?;
            }
            start(&config)
        }
        AdminCommand::Status => print_response(request(&config, "GET", "/admin/v1/status")?),
        AdminCommand::Health => print_response(request(&config, "GET", "/admin/v1/health")?),
        AdminCommand::Version => {
            println!("winbranchctl {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        AdminCommand::Config {
            command: ConfigCommand::Check,
        } => check_config(&config),
        AdminCommand::Logs { follow } => logs(&config, follow),
    }
}

struct Config {
    workspace: PathBuf,
    state_path: PathBuf,
    token_path: PathBuf,
    runtime_path: PathBuf,
    port: u16,
}

impl Config {
    fn from_cli(cli: &Cli) -> Result<Self> {
        let workspace = absolute(&cli.workspace)?;
        let state_path = if cli.state_db.is_absolute() {
            cli.state_db.clone()
        } else {
            workspace.join(&cli.state_db)
        };
        let local_root = env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| workspace.join("state"))
            .join("WinBranch");
        let token_path = cli
            .token_file
            .clone()
            .unwrap_or_else(|| local_root.join("principal.token"));
        Ok(Self {
            workspace,
            state_path,
            token_path,
            runtime_path: local_root.join("runtime"),
            port: cli.port,
        })
    }
}

fn install(config: &Config) -> Result<()> {
    let api = api_binary()?;
    let task_command = format!(
        "\"{}\" --workspace \"{}\" --state-db \"{}\" --token-file \"{}\" --port {}",
        api.display(),
        config.workspace.display(),
        config.state_path.display(),
        config.token_path.display(),
        config.port
    );
    let status = Command::new("schtasks.exe")
        .args([
            "/Create",
            "/F",
            "/SC",
            "ONLOGON",
            "/RL",
            "LIMITED",
            "/TN",
            "WinBranch API",
            "/TR",
            &task_command,
        ])
        .status()?;
    if !status.success() {
        bail!("failed to install the per-user ONLOGON task")
    }
    println!("installed per-user WinBranch API autostart");
    Ok(())
}

fn uninstall() -> Result<()> {
    let status = Command::new("schtasks.exe")
        .args(["/Delete", "/F", "/TN", "WinBranch API"])
        .status()?;
    if !status.success() {
        bail!("failed to remove the per-user WinBranch API task")
    }
    println!("removed per-user WinBranch API autostart");
    Ok(())
}

fn start(config: &Config) -> Result<()> {
    if request(config, "GET", "/admin/v1/health").is_ok() {
        println!("WinBranch API is already running");
        return Ok(());
    }
    let mut command = Command::new(api_binary()?);
    command.args([
        "--workspace",
        &config.workspace.to_string_lossy(),
        "--state-db",
        &config.state_path.to_string_lossy(),
        "--token-file",
        &config.token_path.to_string_lossy(),
        "--port",
        &config.port.to_string(),
    ]);
    hide_window(&mut command);
    command.spawn().context("failed to start winbranch-api")?;
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if request(config, "GET", "/admin/v1/health").is_ok() {
            println!("WinBranch API started");
            return Ok(());
        }
        thread::sleep(Duration::from_millis(100));
    }
    bail!("winbranch-api did not become ready within 10 seconds")
}

fn stop(config: &Config, timeout: u64) -> Result<()> {
    print_response(request(
        config,
        "POST",
        &format!("/admin/v1/drain?timeout_seconds={timeout}"),
    )?)?;
    print_response(request(config, "POST", "/admin/v1/shutdown")?)?;
    let deadline = Instant::now() + Duration::from_secs(timeout.max(1));
    while Instant::now() < deadline {
        if TcpStream::connect_timeout(
            &SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), config.port),
            Duration::from_millis(100),
        )
        .is_err()
        {
            println!("WinBranch API stopped");
            return Ok(());
        }
        thread::sleep(Duration::from_millis(100));
    }
    bail!("winbranch-api did not exit before the drain timeout")
}

fn check_config(config: &Config) -> Result<()> {
    if !config.workspace.is_dir() {
        bail!("workspace does not exist: {}", config.workspace.display())
    }
    let state_parent = config
        .state_path
        .parent()
        .context("state DB path has no parent")?;
    fs::create_dir_all(state_parent)?;
    let token_parent = config
        .token_path
        .parent()
        .context("token path has no parent")?;
    fs::create_dir_all(token_parent)?;
    println!("configuration is valid");
    println!("workspace={}", config.workspace.display());
    println!("state_db={}", config.state_path.display());
    println!("token_file={}", config.token_path.display());
    println!("loopback_port={}", config.port);
    Ok(())
}

fn logs(config: &Config, follow: bool) -> Result<()> {
    let response = request(config, "GET", "/admin/v1/logs")?;
    if response.status != 200 {
        return print_response(response);
    }
    let value: Value = serde_json::from_slice(&response.body)?;
    let Some(path) = value.get("path").and_then(Value::as_str) else {
        bail!("daemon has no configured log path")
    };
    if !follow {
        print!("{}", fs::read_to_string(path)?);
        return Ok(());
    }
    let mut offset = 0;
    loop {
        let text = fs::read_to_string(path)?;
        if text.len() > offset {
            print!("{}", &text[offset..]);
            std::io::stdout().flush()?;
            offset = text.len();
        }
        thread::sleep(Duration::from_millis(500));
    }
}

struct HttpResponse {
    status: u16,
    body: Vec<u8>,
}

fn request(config: &Config, method: &str, target: &str) -> Result<HttpResponse> {
    let token = fs::read_to_string(&config.token_path).with_context(|| {
        format!(
            "cannot read local token {}; is the daemon installed?",
            config.token_path.display()
        )
    })?;
    let address = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), config.port);
    let mut stream = TcpStream::connect_timeout(&address, Duration::from_secs(2))
        .with_context(|| format!("winbranch-api is not reachable at {address}"))?;
    stream.set_read_timeout(Some(Duration::from_secs(35)))?;
    write!(
        stream,
        "{method} {target} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        config.port,
        token.trim()
    )?;
    stream.flush()?;
    let mut bytes = Vec::new();
    stream.read_to_end(&mut bytes)?;
    let header_end = bytes
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .context("invalid HTTP response")?
        + 4;
    let header = std::str::from_utf8(&bytes[..header_end])?;
    let status = header
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .context("HTTP status is missing")?
        .parse()?;
    Ok(HttpResponse {
        status,
        body: bytes[header_end..].to_vec(),
    })
}

fn print_response(response: HttpResponse) -> Result<()> {
    let body: Value = serde_json::from_slice(&response.body)
        .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&response.body).into_owned()));
    println!("{}", serde_json::to_string_pretty(&body)?);
    if response.status >= 400 {
        bail!("management API returned HTTP {}", response.status)
    }
    Ok(())
}

fn api_binary() -> Result<PathBuf> {
    let current = env::current_exe()?;
    let name = if cfg!(windows) {
        "winbranch-api.exe"
    } else {
        "winbranch-api"
    };
    let path = current
        .parent()
        .context("winbranchctl executable has no parent")?
        .join(name);
    if !path.is_file() {
        bail!(
            "winbranch-api binary is missing beside winbranchctl: {}",
            path.display()
        )
    }
    Ok(path)
}

fn absolute(path: &Path) -> Result<PathBuf> {
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        Ok(env::current_dir()?.join(path))
    }
}

#[cfg(windows)]
fn hide_window(command: &mut Command) {
    use std::os::windows::process::CommandExt;
    command.creation_flags(0x0800_0000);
}

#[cfg(not(windows))]
fn hide_window(_command: &mut Command) {}
