use clap::{Parser, ValueEnum};
use std::path::PathBuf;
use winbranch_application::Command;

#[derive(Debug, Parser)]
#[command(
    name = "winbranch",
    version,
    about = "Rust-native Windows VM branch orchestrator"
)]
pub(crate) struct Cli {
    /// Workspace root. This global option may appear before or after subcommands.
    #[arg(long, global = true, default_value = ".")]
    pub(crate) workspace: PathBuf,
    /// SQLite state path, relative to the workspace unless absolute.
    #[arg(long, global = true, default_value = "state/winbranch.db")]
    pub(crate) state_db: PathBuf,
    /// Project to operate on. Interactive mode may use the workspace project
    /// cursor or a unique project; explicit mode never does.
    #[arg(long, global = true, value_name = "PROJECT_ID")]
    pub(crate) project: Option<String>,
    /// Automation contract: require --project and disable branch cursor fallback;
    /// branch-scoped commands must also pass --branch.
    #[arg(long, global = true)]
    pub(crate) explicit: bool,
    /// Override the recipe's host-memory reserve. Without this option every
    /// VM start still enforces resources.min_host_free_after_start_mb.
    #[arg(
        long,
        global = true,
        value_name = "FREE_MIB",
        value_parser = clap::value_parser!(u64).range(1024..)
    )]
    pub(crate) safe: Option<u64>,
    /// Emit the complete stable machine-readable response instead of the
    /// concise human summary.
    #[arg(long, global = true)]
    pub(crate) json: bool,
    /// Show the concise human result followed by the complete structured payload.
    #[arg(long, global = true, conflicts_with = "json")]
    pub(crate) verbose: bool,
    /// Stream schema-versioned progress events to stderr; final output remains on stdout.
    #[arg(long, global = true, value_enum, value_name = "FORMAT")]
    pub(crate) events: Option<EventFormatArg>,
    /// Human-message locale. Machine codes and JSON field names always remain English.
    #[arg(long, global = true, value_enum, default_value_t = LocaleArg::En)]
    pub(crate) locale: LocaleArg,
    #[command(subcommand)]
    pub(crate) command: Command,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum EventFormatArg {
    Jsonl,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum LocaleArg {
    En,
    Ko,
}
