use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

use super::{
    DEFAULT_CLI_ACTOR, DEFAULT_HANDOFF_TAIL_LIMIT, DEFAULT_TAIL_LIMIT, DEFAULT_TAIL_POLL_MS,
};

#[derive(Debug, Parser)]
#[command(
    name = "arlog",
    version,
    about = "Local-first execution ledger & proof-gated human-control gatekeeper"
)]
pub struct Cli {
    /// Override workspace root directory (otherwise searches upward for .arlog/)
    #[arg(long, global = true)]
    pub workspace: Option<PathBuf>,

    /// Target ledger branch (defaults to active HEAD default branch)
    #[arg(long, global = true)]
    pub branch: Option<String>,

    /// Display timezone offset (e.g. +07:00, -05:00, UTC; overrides ARLOG_TZ and config.json)
    #[arg(long, global = true, allow_hyphen_values = true)]
    pub tz: Option<String>,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Initialize a new .arlog/ workspace and bootstrap .mcp.json
    Init(InitArgs),
    /// Record an Intent event updating the active branch goal
    Goal(GoalArgs),
    /// Execute an allowlisted OS command to record an OS-verified Proof event
    Prove(ProveArgs),
    /// Display the Human Control Dashboard, compact A2A handoff, or JSON state
    Status(StatusArgs),
    /// Render full-fidelity human-readable Markdown report or write branch session.md
    #[command(visible_alias = "md")]
    Report(ReportArgs),
    /// Stream recent or live-followed ledger events
    Tail(TailArgs),
    /// Verify BLAKE3 cryptographic hash chain integrity from genesis
    Verify,
    /// Deterministically replay branch state at a specific sequence number
    Replay(ReplayArgs),
    /// Fork an isolated copy-on-write branch from a past sequence number
    Fork(ForkArgs),
    /// Record a Tier 2 HumanCli decision, resolve a pending gate, or issue a proof waiver
    Decide(DecideArgs),
    /// Approve a pending blocking human gate (Tier 2 HumanCli)
    Approve(ApproveArgs),
    /// Revoke/supersede a prior decision (Tier 2 HumanCli)
    Revoke(RevokeArgs),
    /// Verify ledger integrity and clear a halted branch (Tier 2 HumanCli)
    Unhalt(UnhaltArgs),
    /// Run the daemonless stdio JSON-RPC 2.0 MCP server
    Mcp,
    /// Check for or install a checksum-verified release of arlog (Tier 2 HumanCli)
    Update(UpdateArgs),
}

#[derive(Debug, Args)]
pub struct InitArgs {
    /// Do not create or update .mcp.json in the workspace root
    #[arg(long)]
    pub no_mcp_json: bool,

    /// Command name or path written into .mcp.json for the arlog server
    #[arg(long, default_value = "arlog")]
    pub mcp_bin: String,
}

#[derive(Debug, Args)]
pub struct GoalArgs {
    /// Goal description for the active branch
    #[arg(required_unless_present = "clear", conflicts_with = "clear")]
    pub text: Option<String>,

    /// Clear the active branch goal (sets current_goal to null)
    #[arg(long, conflicts_with = "text")]
    pub clear: bool,
}

#[derive(Debug, Args)]
pub struct ProveArgs {
    /// Task identifier associated with this verification proof
    #[arg(long)]
    pub task: String,

    /// Named proof suite declared in .arlog/config.json to execute sequentially
    #[arg(long, conflicts_with = "cmd")]
    pub suite: Option<String>,

    /// Exit with code 0 even if the proof command exits non-zero (Proof RED)
    #[arg(long)]
    pub allow_red: bool,

    /// Command and arguments to execute directly (pass after `--`)
    #[arg(required_unless_present = "suite", last = true)]
    pub cmd: Vec<String>,
}

#[derive(Debug, Args)]
pub struct StatusArgs {
    /// Render token-efficient YAML compact A2A handoff context
    #[arg(long, conflicts_with_all = ["markdown", "json"])]
    pub handoff: bool,

    /// Number of recent delta events to include in --handoff (0..=100)
    #[arg(long, default_value_t = DEFAULT_HANDOFF_TAIL_LIMIT)]
    pub tail: usize,

    /// Render full-fidelity Markdown session log to stdout (deprecated; use `arlog report`)
    #[arg(long, hide = true, conflicts_with_all = ["handoff", "json"])]
    pub markdown: bool,

    /// Atomically materialize session.md inside the active branch directory (deprecated; use `arlog report --write`)
    #[arg(long, hide = true)]
    pub write_session_md: bool,

    /// Emit raw SessionState as pretty JSON
    #[arg(long, conflicts_with_all = ["handoff", "markdown"])]
    pub json: bool,

    /// Show all historical completed tasks in the dashboard (disables recent-5 window)
    #[arg(long, conflicts_with_all = ["handoff", "markdown", "json"])]
    pub all: bool,
}

#[derive(Debug, Args)]
pub struct ReportArgs {
    /// Atomically materialize session.md inside the active branch directory
    #[arg(short = 'w', long)]
    pub write: bool,

    /// Stream rendered Markdown to stdout (default when --write is omitted; combines with --write)
    #[arg(long)]
    pub stdout: bool,

    /// Omit proof output snippets while keeping event metadata, duration, and provenance
    #[arg(
        long,
        visible_alias = "no-proof-output",
        conflicts_with = "expand_proofs"
    )]
    pub summary: bool,

    /// Render all proof output snippets inline instead of folding GREEN proofs in <details>
    #[arg(long, conflicts_with = "summary")]
    pub expand_proofs: bool,
}

#[derive(Debug, Args)]
pub struct TailArgs {
    /// Number of recent events to fetch initially (1..=1000)
    #[arg(short = 'n', long = "limit", default_value_t = DEFAULT_TAIL_LIMIT)]
    pub limit: usize,

    /// Only show events strictly after this sequence number
    #[arg(long)]
    pub since_seq: Option<u64>,

    /// Continuously poll for new events until interrupted or pipe closes
    #[arg(short = 'f', long)]
    pub follow: bool,

    /// Poll interval in milliseconds for --follow (50..=5000)
    #[arg(long, default_value_t = DEFAULT_TAIL_POLL_MS)]
    pub poll_ms: u64,

    /// Emit events as newline-delimited JSON (JSONL)
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct ReplayArgs {
    /// Target sequence number (>= 1) to replay up to
    #[arg(long)]
    pub at: u64,

    /// Emit reconstructed SessionState as pretty JSON instead of dashboard view
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct ForkArgs {
    /// Parent sequence number (>= 1) to anchor the new branch
    #[arg(long)]
    pub at: u64,

    /// New branch name
    #[arg(long)]
    pub name: String,
}

#[derive(Debug, Args)]
pub struct DecideArgs {
    /// Optional pending human request ID to resolve
    #[arg(long)]
    pub req: Option<String>,

    /// Optional task name associated with this decision (required with --waive-proof)
    #[arg(long)]
    pub task: Option<String>,

    /// Recorded decision text
    #[arg(long)]
    pub decision: String,

    /// Rationale explaining this decision
    #[arg(long)]
    pub rationale: String,

    /// Mark this Tier 2 decision as a proof waiver for --task
    #[arg(long)]
    pub waive_proof: bool,

    /// Actor recorded on the decision event
    #[arg(long, default_value = DEFAULT_CLI_ACTOR)]
    pub actor: String,
}

#[derive(Debug, Args)]
pub struct ApproveArgs {
    /// Specific pending human request ID to approve
    #[arg(long)]
    pub req: Option<String>,

    /// Task name with a single pending blocking gate to approve
    #[arg(long)]
    pub task: Option<String>,

    /// Rationale recorded on the approval decision
    #[arg(long, default_value = "Approved via arlog CLI")]
    pub rationale: String,

    /// Actor recorded on the approval event
    #[arg(long, default_value = DEFAULT_CLI_ACTOR)]
    pub actor: String,
}

#[derive(Debug, Args)]
pub struct RevokeArgs {
    /// Sequence number of the prior decision to supersede/revoke
    #[arg(long)]
    pub seq: u64,

    /// Reason for revoking the prior decision
    #[arg(long)]
    pub reason: String,

    /// Actor recorded on the revocation event
    #[arg(long, default_value = DEFAULT_CLI_ACTOR)]
    pub actor: String,
}

#[derive(Debug, Args)]
pub struct UnhaltArgs {
    /// Audit rationale documenting remediation before clearing halt state
    #[arg(long)]
    pub reason: String,

    /// Actor recorded on the remediation event
    #[arg(long, default_value = DEFAULT_CLI_ACTOR)]
    pub actor: String,
}

#[derive(Debug, Args)]
pub struct UpdateArgs {
    /// Pin a specific release tag (e.g. v1.1.1); defaults to latest GitHub Release
    #[arg(long)]
    pub version: Option<String>,

    /// Check current vs. target version without downloading or modifying files
    #[arg(long, conflicts_with_all = ["force", "install_dir"])]
    pub check: bool,

    /// Reinstall even if already running the target version
    #[arg(long)]
    pub force: bool,

    /// Override destination directory instead of replacing the running binary path
    #[arg(long)]
    pub install_dir: Option<PathBuf>,
}
