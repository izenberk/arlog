use std::path::PathBuf;

use clap::{ArgGroup, Args, Parser, Subcommand, ValueEnum};

use crate::core::domain::{InitPreset, ProofEnvMode, UntrackedPolicy, WaiverKind};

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

    /// Target historical or archived session ID for strictly read-only inspection
    #[arg(long, global = true)]
    pub session: Option<String>,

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
    /// Display read-only ledger telemetry, byte share, task health, and handoff budget
    Stats(StatsArgs),
    /// Run inline BLAKE3/attestation verification and the 33-rule audit engine
    Audit(AuditArgs),
    /// Inspect a single ledger event by sequence number (with bounded proof slicing on Proof events)
    Show(ShowArgs),
    /// Inspect a Proof event's bounded UTF-8 output slice, provenance, and env_passed_keys
    ProofDetail(ProofDetailArgs),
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
    Mcp(McpArgs),
    /// Manage proof execution allowlist rules in .arlog/config.json (Tier 2 HumanCli)
    Allowlist(AllowlistArgs),
    /// Manage named proof suites in .arlog/config.json (Tier 2 HumanCli)
    Suite(SuiteArgs),
    /// Manage workspace policy settings and out-of-workspace Tier-2 policy seal (Tier 2 HumanCli)
    Policy(PolicyArgs),
    /// Manage ledger sessions (rollover, list, archive, prune) (Tier 2 HumanCli)
    Session(SessionArgs),
    /// Inspect ledger branches for the active or --session target
    Branch(BranchArgs),
    /// Claim, release, or forcibly reclaim a task on the active branch (Tier 2 HumanCli)
    Claim(ClaimArgs),
    /// Manage per-machine Ed25519 identity and trusted peer registry (Tier 2 HumanCli)
    Machine(MachineArgs),
    /// Export or import workspace E2EE recovery tokens (Tier 2 HumanCli)
    Key(KeyArgs),
    /// Synchronize end-to-end encrypted ledgers via Git orphan refs, zero-knowledge relay, or portable bundle files (Tier 2 HumanCli)
    Sync(SyncArgs),
    /// Manage and run the zero-knowledge live sync relay server (Tier 2 HumanCli)
    Serve(ServeArgs),
    /// Print or install the bundled arlog-ops agent skill
    Skill(SkillArgs),
    /// Check for or install a checksum-verified release of arlog (Tier 2 HumanCli)
    Update(UpdateArgs),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum PresetArg {
    Rust,
    Node,
    Pnpm,
    Yarn,
    Bun,
    Go,
    Python,
    PythonUv,
}

impl From<PresetArg> for InitPreset {
    fn from(value: PresetArg) -> Self {
        match value {
            PresetArg::Rust => Self::Rust,
            PresetArg::Node => Self::Node,
            PresetArg::Pnpm => Self::Pnpm,
            PresetArg::Yarn => Self::Yarn,
            PresetArg::Bun => Self::Bun,
            PresetArg::Go => Self::Go,
            PresetArg::Python => Self::Python,
            PresetArg::PythonUv => Self::PythonUv,
        }
    }
}

#[derive(Debug, Args)]
pub struct InitArgs {
    /// Do not create or update .mcp.json in the workspace root
    #[arg(long)]
    pub no_mcp_json: bool,

    /// Command name or path written into .mcp.json for the arlog server
    #[arg(long, default_value = "arlog")]
    pub mcp_bin: String,

    /// Opt-in language preset populating narrow allowlist rules and a starter `default` proof suite
    #[arg(long, value_enum)]
    pub preset: Option<PresetArg>,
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
    #[arg(long, conflicts_with_all = ["handoff", "markdown", "json", "task"])]
    pub all: bool,

    /// Render a compact task-scoped context handoff (or JSON TaskContextPacket with --json)
    #[arg(long, conflicts_with_all = ["markdown", "all"])]
    pub task: Option<String>,

    /// Maximum UTF-8 byte budget for task-scoped handoff (512..=8192, default 2048; requires --task)
    #[arg(long, conflicts_with_all = ["markdown", "json", "all"])]
    pub max_bytes: Option<usize>,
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

    /// Filter by event type (repeatable or comma-separated: intent,rationale,tool_call,file_diff,proof,state_update,human_request,human_decision,security_audit)
    #[arg(long = "type", value_delimiter = ',')]
    pub event_types: Vec<String>,

    /// Filter events linked to a specific task identifier
    #[arg(long)]
    pub task: Option<String>,

    /// Filter events authored by a specific actor identifier
    #[arg(long)]
    pub actor: Option<String>,

    /// Filter proof events by stage (RED or GREEN)
    #[arg(long)]
    pub stage: Option<String>,

    /// Continuously poll for new events until interrupted or pipe closes
    #[arg(short = 'f', long)]
    pub follow: bool,

    /// Poll interval in milliseconds for --follow (50..=5000)
    #[arg(long, default_value_t = DEFAULT_TAIL_POLL_MS)]
    pub poll_ms: u64,

    /// Emit events as newline-delimited JSON (JSONL)
    #[arg(long, conflicts_with = "csv")]
    pub json: bool,

    /// Emit events as RFC-4180 CSV with spreadsheet formula-injection neutralization
    #[arg(long, conflicts_with = "json")]
    pub csv: bool,
}

#[derive(Debug, Args)]
pub struct StatsArgs {
    /// Emit ledger statistics as pretty JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum AuditFormatArg {
    #[default]
    Text,
    Json,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum AuditFailOnArg {
    Critical,
    High,
    Medium,
    Low,
}

#[derive(Debug, Args)]
pub struct AuditArgs {
    /// Scope audit findings and events to a specific task identifier
    #[arg(long)]
    pub task: Option<String>,

    /// Only inspect events strictly after this sequence number
    #[arg(long)]
    pub since_seq: Option<u64>,

    /// Maximum character budget for the serialized JSON digest (512..=16384, default 8192)
    #[arg(long)]
    pub max_chars: Option<usize>,

    /// Output format (`text` or `json`; conflicts with `--json`)
    #[arg(long, value_enum, conflicts_with = "json")]
    pub format: Option<AuditFormatArg>,

    /// Shorthand for `--format json` (conflicts with `--format`)
    #[arg(long, conflicts_with = "format")]
    pub json: bool,

    /// Exit with code 1 when any risk flag meets or exceeds this severity (integrity failures always exit 3)
    #[arg(long, value_enum)]
    pub fail_on: Option<AuditFailOnArg>,
}

#[derive(Debug, Args)]
pub struct ShowArgs {
    /// Event sequence number (>= 1) to inspect
    pub seq: u64,

    /// Byte offset into a Proof event's output_snippet (Proof events only)
    #[arg(long)]
    pub offset: Option<usize>,

    /// Maximum UTF-8 bytes of a Proof event's output_snippet to return (1..=16384, default 4096; Proof events only)
    #[arg(long)]
    pub max_bytes: Option<usize>,

    /// Emit full event inspection envelope as pretty JSON (conflicts with `--raw`)
    #[arg(long, conflicts_with = "raw")]
    pub json: bool,

    /// Emit exact captured Proof output slice verbatim to stdout (Proof events only; conflicts with `--json`)
    #[arg(long, conflicts_with = "json")]
    pub raw: bool,
}

#[derive(Debug, Args)]
pub struct ProofDetailArgs {
    /// Proof event sequence number (>= 1) to inspect
    pub seq: u64,

    /// Byte offset into the Proof event's output_snippet (default 0)
    #[arg(long, default_value_t = 0)]
    pub offset: usize,

    /// Maximum UTF-8 bytes of the Proof event's output_snippet to return (1..=16384, default 4096)
    #[arg(long)]
    pub max_bytes: Option<usize>,

    /// Emit ProofDetail as pretty JSON matching MCP arlog_get_proof_detail (conflicts with `--raw`)
    #[arg(long, conflicts_with = "raw")]
    pub json: bool,

    /// Emit exact captured Proof output slice verbatim to stdout (conflicts with `--json`)
    #[arg(long, conflicts_with = "json")]
    pub raw: bool,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum WaiverKindArg {
    Standard,
    NonCode,
}

impl WaiverKindArg {
    pub const fn into_domain(self) -> Option<WaiverKind> {
        match self {
            Self::Standard => None,
            Self::NonCode => Some(WaiverKind::NonCode),
        }
    }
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

    /// Optional waiver classification (requires --waive-proof; use `non-code` for docs/spec tasks)
    #[arg(long, value_enum, requires = "waive_proof")]
    pub waiver_kind: Option<WaiverKindArg>,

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

#[derive(Debug, Args, Default)]
pub struct McpArgs {
    /// Start MCP server in strict read-only audit mode (exposes only read/audit tools; rejects all writes/proofs)
    #[arg(long, conflicts_with_all = ["default_actor", "model_id"])]
    pub read_only: bool,

    /// Default actor recorded on MCP tool events when omitted (overrides ARLOG_ACTOR and clientInfo.name)
    #[arg(long)]
    pub default_actor: Option<String>,

    /// Default optional model_id metadata attached to MCP tool events (overrides ARLOG_MODEL_ID)
    #[arg(long)]
    pub model_id: Option<String>,
}

#[derive(Debug, Args)]
pub struct AllowlistArgs {
    #[command(subcommand)]
    pub command: AllowlistCommand,
}

#[derive(Debug, Subcommand)]
pub enum AllowlistCommand {
    /// List configured proof allowlist rules
    List {
        /// Emit allowlist rules as JSON
        #[arg(long)]
        json: bool,
    },
    /// Add or replace an allowlist rule for a program
    Add(AllowlistAddArgs),
    /// Remove an allowlist rule for a program
    Remove(AllowlistRemoveArgs),
}

#[derive(Debug, Args)]
pub struct AllowlistAddArgs {
    /// Program executable name or path (shell wrappers are forbidden)
    pub program: String,

    /// Allowed first-argument prefix (repeatable; required unless --allow-any-args is passed)
    #[arg(
        long = "prefix",
        conflicts_with = "allow_any_args",
        allow_hyphen_values = true
    )]
    pub prefix: Vec<String>,

    /// Explicitly allow any argument vector for this program (empty prefix list)
    #[arg(long, conflicts_with = "prefix")]
    pub allow_any_args: bool,

    /// Optional per-rule execution timeout in seconds (1..=3600)
    #[arg(long)]
    pub timeout: Option<u64>,

    /// Overwrite an existing allowlist rule for the same program
    #[arg(long)]
    pub replace: bool,
}

#[derive(Debug, Args)]
pub struct AllowlistRemoveArgs {
    /// Program name to remove from the allowlist
    pub program: String,
}

#[derive(Debug, Args)]
pub struct SessionArgs {
    #[command(subcommand)]
    pub command: SessionCommand,
}

#[derive(Debug, Subcommand)]
pub enum SessionCommand {
    /// Start a fresh genesis-anchored session (YYYY-MM-DD-NNN) and swap .arlog/HEAD atomically
    New(SessionNewArgs),
    /// List live and/or archived sessions with lineage, health, and sync capacity
    List(SessionListArgs),
    /// Move closed historical sessions from .arlog/sessions/ into .arlog/archive/
    Archive(SessionArchiveArgs),
    /// Permanently delete selected historical sessions (live or --archived)
    Prune(SessionPruneArgs),
}

#[derive(Debug, Args)]
pub struct SessionListArgs {
    /// List only archived sessions in .arlog/archive/
    #[arg(long, conflicts_with = "all")]
    pub archived: bool,

    /// List both live (.arlog/sessions/) and archived (.arlog/archive/) sessions
    #[arg(long, conflicts_with = "archived")]
    pub all: bool,

    /// Emit session list as pretty JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
#[command(group(
    ArgGroup::new("archive_selector")
        .required(true)
        .multiple(false)
        .args(["ids", "keep_last", "before"])
))]
pub struct SessionArchiveArgs {
    /// Explicit historical session IDs to archive
    #[arg(value_name = "SESSION_ID")]
    pub ids: Vec<String>,

    /// Keep the newest N live sessions (HEAD is always retained) and archive older ones (1..=4096)
    #[arg(long)]
    pub keep_last: Option<usize>,

    /// Archive live sessions with YYYY-MM-DD prefix strictly before this calendar date
    #[arg(long, value_name = "YYYY-MM-DD")]
    pub before: Option<String>,

    /// Preview matching sessions and run safety checks without mutating disk
    #[arg(long)]
    pub dry_run: bool,

    /// Allow archiving halted, corrupt, or open-task/pending-gate historical sessions (never affects HEAD)
    #[arg(long)]
    pub force: bool,

    /// Emit archive plan/result as pretty JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
#[command(group(
    ArgGroup::new("prune_selector")
        .required(true)
        .multiple(false)
        .args(["ids", "keep_last", "before"])
))]
pub struct SessionPruneArgs {
    /// Prune archived sessions in .arlog/archive/ instead of live sessions in .arlog/sessions/
    #[arg(long)]
    pub archived: bool,

    /// Explicit historical session IDs to permanently delete
    #[arg(value_name = "SESSION_ID")]
    pub ids: Vec<String>,

    /// Keep the newest N sessions and prune older ones (1..=4096 live, 0..=4096 --archived)
    #[arg(long)]
    pub keep_last: Option<usize>,

    /// Prune sessions with YYYY-MM-DD prefix strictly before this calendar date
    #[arg(long, value_name = "YYYY-MM-DD")]
    pub before: Option<String>,

    /// Preview matching sessions and run safety checks without mutating disk
    #[arg(long)]
    pub dry_run: bool,

    /// Allow pruning halted, corrupt, or open-task/pending-gate historical sessions (never affects HEAD)
    #[arg(long)]
    pub force: bool,

    /// Emit prune plan/result as pretty JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct BranchArgs {
    #[command(subcommand)]
    pub command: BranchCommand,
}

#[derive(Debug, Subcommand)]
pub enum BranchCommand {
    /// List branches in the active session (or --session <ID>)
    List(BranchListArgs),
}

#[derive(Debug, Args)]
pub struct BranchListArgs {
    /// Emit branch list as pretty JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct SessionNewArgs {
    /// Carry over active goal, open tasks, unresolved gates, and active non-waiver Tier-2 decisions as genesis events
    #[arg(long)]
    pub carry_open: bool,

    /// Actor recorded on carryover events when --carry-open is set
    #[arg(long, default_value = DEFAULT_CLI_ACTOR)]
    pub actor: String,
}

#[derive(Debug, Args)]
pub struct ClaimArgs {
    /// Target task identifier to claim, release, or reclaim
    pub task: String,

    /// Release the active claim on this task
    #[arg(long, conflicts_with_all = ["reclaim", "reason"])]
    pub release: bool,

    /// Forcibly reclaim ownership of a stalled/crashed worker's task (requires --reason)
    #[arg(long, requires = "reason", conflicts_with = "release")]
    pub reclaim: bool,

    /// Mandatory rationale explaining why the claim is being forcibly reclaimed
    #[arg(long, requires = "reclaim")]
    pub reason: Option<String>,

    /// Actor recorded as the claim holder or operator
    #[arg(long, default_value = DEFAULT_CLI_ACTOR)]
    pub actor: String,
}

#[derive(Debug, Args)]
pub struct SkillArgs {
    #[command(subcommand)]
    pub command: SkillCommand,
}

#[derive(Debug, Subcommand)]
pub enum SkillCommand {
    /// Print the bundled slim arlog-ops SKILL.md (or companion CLI reference with --cli-ref) to stdout
    Print(SkillPrintArgs),
    /// Install the bundled arlog-ops SKILL.md and references/cli.md to a target directory or tool preset
    Install(SkillInstallArgs),
}

#[derive(Debug, Args)]
pub struct SkillPrintArgs {
    /// Print the companion CLI fallback and Tier-2 admin command reference (references/cli.md)
    #[arg(long)]
    pub cli_ref: bool,
}

#[derive(Debug, Args)]
#[command(group(
    ArgGroup::new("skill_target")
        .required(true)
        .multiple(false)
        .args(["dir", "project", "claude", "codex", "gemini"])
))]
pub struct SkillInstallArgs {
    /// Explicit base directory where `arlog-ops/SKILL.md` will be installed
    #[arg(long)]
    pub dir: Option<PathBuf>,

    /// Install into `<workspace-or-cwd>/.agents/skills/arlog-ops/SKILL.md`
    #[arg(long)]
    pub project: bool,

    /// Install into `~/.claude/skills/arlog-ops/SKILL.md`
    #[arg(long)]
    pub claude: bool,

    /// Install into `~/.codex/skills/arlog-ops/SKILL.md`
    #[arg(long)]
    pub codex: bool,

    /// Install into `~/.gemini/config/skills/arlog-ops/SKILL.md`
    #[arg(long)]
    pub gemini: bool,

    /// Overwrite an existing regular `SKILL.md` file (symlinks are still rejected)
    #[arg(long)]
    pub force: bool,
}

#[derive(Debug, Args)]
pub struct MachineArgs {
    #[command(subcommand)]
    pub command: MachineCommand,
}

#[derive(Debug, Subcommand)]
pub enum MachineCommand {
    /// Initialize local device Ed25519 identity, workspace E2EE key, and enroll this machine
    Init(MachineInitArgs),
    /// List enrolled and revoked machines in .arlog/machines.json
    List(MachineListArgs),
    /// Trust an external peer machine's Ed25519 public key in .arlog/machines.json
    Trust(MachineTrustArgs),
    /// Enroll a machine public key on a remote zero-knowledge relay under workspace root authority
    Enroll(MachineEnrollArgs),
    /// Revoke a previously enrolled machine in .arlog/machines.json (and optionally on a relay)
    Revoke(MachineRevokeArgs),
}

#[derive(Debug, Args)]
pub struct MachineInitArgs {
    /// Explicit machine identifier (defaults to sanitized hostname + random hex suffix)
    #[arg(long)]
    pub id: Option<String>,

    /// Human-readable label for this workstation (e.g. "desktop", "macbook-pro")
    #[arg(long)]
    pub name: Option<String>,

    /// Optional passphrase to encrypt the workspace E2EE key at rest (or set ARLOG_PASSPHRASE)
    #[arg(long, allow_hyphen_values = true, conflicts_with_all = ["passphrase_file", "passphrase_stdin"])]
    pub passphrase: Option<String>,

    /// Read passphrase from a regular owner-only file (<= 4 KiB; conflicts with --passphrase/--passphrase-stdin)
    #[arg(long, conflicts_with_all = ["passphrase", "passphrase_stdin"])]
    pub passphrase_file: Option<PathBuf>,

    /// Read passphrase from stdin (<= 4 KiB; conflicts with --passphrase/--passphrase-file)
    #[arg(long, conflicts_with_all = ["passphrase", "passphrase_file"])]
    pub passphrase_stdin: bool,
}

#[derive(Debug, Args)]
pub struct MachineListArgs {
    /// Emit raw MachineRegistry as pretty JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct MachineTrustArgs {
    /// Peer machine identifier
    #[arg(long)]
    pub id: String,

    /// Peer 32-byte Ed25519 public key encoded as 43-char base64url (no padding)
    #[arg(long, allow_hyphen_values = true)]
    pub pubkey: String,

    /// Optional human-readable workstation label
    #[arg(long)]
    pub name: Option<String>,
}

#[derive(Debug, Args)]
pub struct MachineEnrollArgs {
    /// Relay base URL (http://host[:port]; optional if ARLOG_RELAY or a saved default relay is configured)
    #[arg(long)]
    pub relay: Option<String>,

    /// Machine identifier to enroll on the relay
    #[arg(long)]
    pub id: String,

    /// Peer 32-byte Ed25519 public key (43-char base64url; defaults to local .arlog/machines.json entry)
    #[arg(long, allow_hyphen_values = true)]
    pub pubkey: Option<String>,

    /// Optional human-readable workstation label
    #[arg(long)]
    pub name: Option<String>,

    /// Explicit workspace ULID when workspace is not enrolled locally
    #[arg(long)]
    pub workspace_id: Option<String>,

    /// Optional passphrase to unlock a passphrase-protected workspace root key (or set ARLOG_PASSPHRASE)
    #[arg(long, allow_hyphen_values = true, conflicts_with_all = ["passphrase_file", "passphrase_stdin"])]
    pub passphrase: Option<String>,

    /// Read root-key passphrase from a regular owner-only file (<= 4 KiB)
    #[arg(long, conflicts_with_all = ["passphrase", "passphrase_stdin"])]
    pub passphrase_file: Option<PathBuf>,

    /// Read root-key passphrase from stdin (<= 4 KiB)
    #[arg(long, conflicts_with_all = ["passphrase", "passphrase_file"])]
    pub passphrase_stdin: bool,

    /// Optional explicit monotonic admin_seq (>= 1) override for multi-host root operators
    #[arg(long)]
    pub admin_seq: Option<u64>,

    /// Maximum transport timeout in seconds (1..=60)
    #[arg(long, default_value_t = crate::core::domain::DEFAULT_RELAY_TIMEOUT_SECS)]
    pub timeout: u64,

    /// Emit relay enrollment summary as pretty JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct MachineRevokeArgs {
    /// Machine identifier to revoke
    #[arg(long)]
    pub id: String,

    /// Non-empty audit reason for revocation
    #[arg(long)]
    pub reason: String,

    /// Optional relay base URL (http://host[:port]) to revoke on remotely under root authority first
    #[arg(long)]
    pub relay: Option<String>,

    /// Revoke on the relay only without modifying local .arlog/machines.json (requires --relay)
    #[arg(long, requires = "relay")]
    pub relay_only: bool,

    /// Explicit workspace ULID when using --relay without local .arlog/machines.json
    #[arg(long, requires = "relay")]
    pub workspace_id: Option<String>,

    /// Optional passphrase to unlock a passphrase-protected workspace root key (or set ARLOG_PASSPHRASE)
    #[arg(long, requires = "relay", allow_hyphen_values = true, conflicts_with_all = ["passphrase_file", "passphrase_stdin"])]
    pub passphrase: Option<String>,

    /// Read root-key passphrase from a regular owner-only file (<= 4 KiB; requires --relay)
    #[arg(long, requires = "relay", conflicts_with_all = ["passphrase", "passphrase_stdin"])]
    pub passphrase_file: Option<PathBuf>,

    /// Read root-key passphrase from stdin (<= 4 KiB; requires --relay)
    #[arg(long, requires = "relay", conflicts_with_all = ["passphrase", "passphrase_file"])]
    pub passphrase_stdin: bool,

    /// Optional explicit monotonic admin_seq (>= 1) override for multi-host root operators
    #[arg(long, requires = "relay")]
    pub admin_seq: Option<u64>,

    /// Maximum transport timeout in seconds (1..=60)
    #[arg(long, default_value_t = crate::core::domain::DEFAULT_RELAY_TIMEOUT_SECS)]
    pub timeout: u64,

    /// Emit revocation summary as pretty JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct KeyArgs {
    #[command(subcommand)]
    pub command: KeyCommand,
}

#[derive(Debug, Subcommand)]
pub enum KeyCommand {
    /// Export a checksummed workspace E2EE recovery token (`arlog-rec-v2:` or `arlog-rec-v2p:`)
    ExportRecovery(KeyExportRecoveryArgs),
    /// Import a workspace E2EE recovery token into the local external keystore
    ImportRecovery(KeyImportRecoveryArgs),
    /// Initialize (or inspect) the dedicated workspace root Ed25519 authority keypair for relay admin
    InitRoot(KeyInitRootArgs),
    /// Export a checksummed workspace root authority token (`arlog-root-v2:` or `arlog-root-v2p:`)
    ExportRoot(KeyExportRecoveryArgs),
    /// Import a workspace root authority token into the local external keystore
    ImportRoot(KeyImportRecoveryArgs),
}

#[derive(Debug, Args)]
pub struct KeyInitRootArgs {
    /// Optional passphrase to encrypt the workspace root key at rest (or set ARLOG_PASSPHRASE)
    #[arg(long, allow_hyphen_values = true, conflicts_with_all = ["passphrase_file", "passphrase_stdin"])]
    pub passphrase: Option<String>,

    /// Read root-key passphrase from a regular owner-only file (<= 4 KiB)
    #[arg(long, conflicts_with_all = ["passphrase", "passphrase_stdin"])]
    pub passphrase_file: Option<PathBuf>,

    /// Read root-key passphrase from stdin (<= 4 KiB)
    #[arg(long, conflicts_with_all = ["passphrase", "passphrase_file"])]
    pub passphrase_stdin: bool,

    /// Emit root authority metadata as pretty JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct KeyExportRecoveryArgs {
    /// Passphrase to unlock a passphrase-protected local workspace key (or set ARLOG_PASSPHRASE)
    #[arg(long, allow_hyphen_values = true, conflicts_with_all = ["passphrase_file", "passphrase_stdin"])]
    pub passphrase: Option<String>,

    /// Read unlock passphrase from a regular owner-only file (<= 4 KiB)
    #[arg(long, conflicts_with_all = ["passphrase", "passphrase_stdin"])]
    pub passphrase_file: Option<PathBuf>,

    /// Read unlock passphrase from stdin (<= 4 KiB; conflicts with --wrap-passphrase-stdin)
    #[arg(long, conflicts_with_all = ["passphrase", "passphrase_file", "wrap_passphrase_stdin"])]
    pub passphrase_stdin: bool,

    /// Optional passphrase to wrap the exported token with Argon2id + XChaCha20-Poly1305 (or set ARLOG_WRAP_PASSPHRASE)
    #[arg(long, allow_hyphen_values = true, conflicts_with_all = ["wrap_passphrase_file", "wrap_passphrase_stdin"])]
    pub wrap_passphrase: Option<String>,

    /// Read wrap passphrase from a regular owner-only file (<= 4 KiB)
    #[arg(long, conflicts_with_all = ["wrap_passphrase", "wrap_passphrase_stdin"])]
    pub wrap_passphrase_file: Option<PathBuf>,

    /// Read wrap passphrase from stdin (<= 4 KiB; conflicts with --passphrase-stdin)
    #[arg(long, conflicts_with_all = ["wrap_passphrase", "wrap_passphrase_file", "passphrase_stdin"])]
    pub wrap_passphrase_stdin: bool,
}

#[derive(Debug, Args)]
#[command(group(
    ArgGroup::new("recovery_source")
        .required(true)
        .multiple(false)
        .args(["token", "token_file"])
))]
pub struct KeyImportRecoveryArgs {
    /// Checksummed recovery token (`arlog-rec-v2:...` or `arlog-rec-v2p:...`)
    #[arg(long)]
    pub token: Option<String>,

    /// Regular file containing the recovery token (<= 512 bytes)
    #[arg(long)]
    pub token_file: Option<PathBuf>,

    /// Passphrase to unwrap an `arlog-rec-v2p:` token (or set ARLOG_PASSPHRASE)
    #[arg(long, allow_hyphen_values = true, conflicts_with_all = ["passphrase_file", "passphrase_stdin"])]
    pub passphrase: Option<String>,

    /// Read token-unwrap passphrase from a regular owner-only file (<= 4 KiB)
    #[arg(long, conflicts_with_all = ["passphrase", "passphrase_stdin"])]
    pub passphrase_file: Option<PathBuf>,

    /// Read token-unwrap passphrase from stdin (<= 4 KiB; conflicts with --lock-passphrase-stdin)
    #[arg(long, conflicts_with_all = ["passphrase", "passphrase_file", "lock_passphrase_stdin"])]
    pub passphrase_stdin: bool,

    /// Optional passphrase to encrypt the imported key at rest in the local keystore (or set ARLOG_LOCK_PASSPHRASE)
    #[arg(long, allow_hyphen_values = true, conflicts_with_all = ["lock_passphrase_file", "lock_passphrase_stdin"])]
    pub lock_passphrase: Option<String>,

    /// Read local keystore lock passphrase from a regular owner-only file (<= 4 KiB)
    #[arg(long, conflicts_with_all = ["lock_passphrase", "lock_passphrase_stdin"])]
    pub lock_passphrase_file: Option<PathBuf>,

    /// Read local keystore lock passphrase from stdin (<= 4 KiB; conflicts with --passphrase-stdin)
    #[arg(long, conflicts_with_all = ["lock_passphrase", "lock_passphrase_file", "passphrase_stdin"])]
    pub lock_passphrase_stdin: bool,
}

#[derive(Debug, Args)]
pub struct SyncArgs {
    #[command(subcommand)]
    pub command: SyncCommand,
}

#[derive(Debug, Subcommand)]
pub enum SyncCommand {
    /// Export an authenticated, E2EE encrypted sync bundle file (excludes .arlog/config.json)
    Export(SyncExportArgs),
    /// Verify, decrypt, plan, and atomically import an E2EE sync bundle file
    Import(SyncImportArgs),
    /// Push an authenticated E2EE snapshot to a relay or per-machine Git orphan ref (refs/arlog/*)
    Push(SyncPushArgs),
    /// Fetch, verify, decrypt, plan, and atomically import peer E2EE snapshots from a relay or Git orphan refs
    Pull(SyncPullArgs),
    /// Inspect local and remote synchronization status (read-only)
    Status(SyncStatusArgs),
    /// Run the foreground live sync watcher against a zero-knowledge relay (SSE + debounced push + fallback poll)
    Watch(SyncWatchArgs),
    /// Manage remembered machine-global and per-workspace default sync targets (out-of-workspace)
    Remote(SyncRemoteArgs),
}

#[derive(Debug, Args)]
pub struct SyncRemoteArgs {
    #[command(subcommand)]
    pub command: SyncRemoteCommand,
}

#[derive(Debug, Subcommand)]
pub enum SyncRemoteCommand {
    /// Save a default sync target (relay URL or Git remote) and/or Git fallback guard
    Set(SyncRemoteSetArgs),
    /// Show the effective sync target, resolution source, and saved global/workspace defaults
    Show(SyncRemoteShowArgs),
    /// Clear the workspace default, global default, or all saved workspace overrides
    Clear(SyncRemoteClearArgs),
}

#[derive(Debug, Args)]
#[command(group(
    ArgGroup::new("sync_remote_mutation")
        .required(true)
        .multiple(true)
        .args(["relay", "remote", "disable_git_fallback", "allow_git_fallback"])
))]
pub struct SyncRemoteSetArgs {
    /// Default zero-knowledge relay base URL (`http://host[:port]`; conflicts with --remote)
    #[arg(long, conflicts_with = "remote")]
    pub relay: Option<String>,

    /// Default Git remote name (conflicts with --relay)
    #[arg(long, conflicts_with = "relay")]
    pub remote: Option<String>,

    /// Apply to the machine-global default instead of the current workspace
    #[arg(long)]
    pub global: bool,

    /// Fail closed instead of falling back to Git `origin` when no default sync target is set
    #[arg(long, conflicts_with = "allow_git_fallback")]
    pub disable_git_fallback: bool,

    /// Allow falling back to Git `origin` when no default sync target is set
    #[arg(long, conflicts_with = "disable_git_fallback")]
    pub allow_git_fallback: bool,

    /// Emit saved sync remote summary as pretty JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct SyncRemoteShowArgs {
    /// Emit resolved sync remote details as pretty JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct SyncRemoteClearArgs {
    /// Clear the machine-global default instead of the current workspace override
    #[arg(long, conflicts_with = "all_workspaces")]
    pub global: bool,

    /// Clear all saved per-workspace overrides (preserves global default)
    #[arg(long, conflicts_with = "global")]
    pub all_workspaces: bool,

    /// Emit clear summary as pretty JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
#[command(group(
    ArgGroup::new("push_explicit_target")
        .multiple(false)
        .args(["relay", "remote"])
))]
pub struct SyncPushArgs {
    /// Configured Git remote name to push to (conflicts with --relay)
    #[arg(long, conflicts_with = "relay")]
    pub remote: Option<String>,

    /// Zero-knowledge relay base URL (`http://host[:port]`; conflicts with --remote)
    #[arg(long, conflicts_with = "remote")]
    pub relay: Option<String>,

    /// Save the explicit `--relay` or `--remote` as this workspace's default after push succeeds
    #[arg(short = 'u', long = "set-default", requires = "push_explicit_target")]
    pub set_default: bool,

    /// Optional passphrase to unlock a passphrase-protected workspace key (or set ARLOG_PASSPHRASE)
    #[arg(long, allow_hyphen_values = true, conflicts_with_all = ["passphrase_file", "passphrase_stdin"])]
    pub passphrase: Option<String>,

    /// Read workspace-key passphrase from a regular owner-only file (<= 4 KiB)
    #[arg(long, conflicts_with_all = ["passphrase", "passphrase_stdin"])]
    pub passphrase_file: Option<PathBuf>,

    /// Read workspace-key passphrase from stdin (<= 4 KiB)
    #[arg(long, conflicts_with_all = ["passphrase", "passphrase_file"])]
    pub passphrase_stdin: bool,

    /// Maximum transport timeout in seconds (1..=60)
    #[arg(long, default_value_t = crate::core::domain::DEFAULT_SYNC_TIMEOUT_SECS)]
    pub timeout: u64,

    /// Emit push summary as pretty JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
#[command(group(
    ArgGroup::new("pull_explicit_target")
        .multiple(false)
        .args(["relay", "remote"])
))]
pub struct SyncPullArgs {
    /// Configured Git remote name to pull from (conflicts with --relay)
    #[arg(long, conflicts_with = "relay")]
    pub remote: Option<String>,

    /// Zero-knowledge relay base URL (`http://host[:port]`; conflicts with --remote)
    #[arg(long, conflicts_with = "remote")]
    pub relay: Option<String>,

    /// Save the explicit `--relay` or `--remote` as this workspace's default after pull succeeds
    #[arg(
        short = 'u',
        long = "set-default",
        requires = "pull_explicit_target",
        conflicts_with = "dry_run"
    )]
    pub set_default: bool,

    /// Pull only a specific peer machine ID instead of all peer refs
    #[arg(long)]
    pub machine: Option<String>,

    /// Explicit workspace ULID when bootstrapping an unenrolled workspace
    #[arg(long)]
    pub workspace_id: Option<String>,

    /// Optional passphrase to unlock a passphrase-protected workspace key (or set ARLOG_PASSPHRASE)
    #[arg(long, allow_hyphen_values = true, conflicts_with_all = ["passphrase_file", "passphrase_stdin"])]
    pub passphrase: Option<String>,

    /// Read workspace-key passphrase from a regular owner-only file (<= 4 KiB)
    #[arg(long, conflicts_with_all = ["passphrase", "passphrase_stdin"])]
    pub passphrase_file: Option<PathBuf>,

    /// Read workspace-key passphrase from stdin (<= 4 KiB)
    #[arg(long, conflicts_with_all = ["passphrase", "passphrase_file"])]
    pub passphrase_stdin: bool,

    /// Maximum transport timeout in seconds (1..=60)
    #[arg(long, default_value_t = crate::core::domain::DEFAULT_SYNC_TIMEOUT_SECS)]
    pub timeout: u64,

    /// Fetch, verify, and plan sync actions without mutating .arlog/ or local tracking refs
    #[arg(long)]
    pub dry_run: bool,

    /// Emit pull summary as pretty JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct SyncStatusArgs {
    /// Configured Git remote name to inspect (defaults to `origin`; conflicts with --relay)
    #[arg(long, conflicts_with = "relay")]
    pub remote: Option<String>,

    /// Zero-knowledge relay base URL (`http://host[:port]`; conflicts with --remote)
    #[arg(long, conflicts_with = "remote")]
    pub relay: Option<String>,

    /// Explicit workspace ULID when local workspace is not yet enrolled
    #[arg(long)]
    pub workspace_id: Option<String>,

    /// Maximum transport timeout in seconds (1..=60)
    #[arg(long, default_value_t = crate::core::domain::DEFAULT_SYNC_TIMEOUT_SECS)]
    pub timeout: u64,

    /// Inspect only local registry and local tracking refs without contacting the remote or relay
    #[arg(long)]
    pub offline: bool,

    /// Emit status report as pretty JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct SyncWatchArgs {
    /// Zero-knowledge relay base URL (`http://host[:port]`; optional if ARLOG_RELAY or a saved default relay is configured)
    #[arg(long)]
    pub relay: Option<String>,

    /// Optional passphrase to unlock a passphrase-protected workspace key once at startup (or set ARLOG_PASSPHRASE)
    #[arg(long, allow_hyphen_values = true, conflicts_with_all = ["passphrase_file", "passphrase_stdin"])]
    pub passphrase: Option<String>,

    /// Read workspace-key passphrase from a regular owner-only file (<= 4 KiB)
    #[arg(long, conflicts_with_all = ["passphrase", "passphrase_stdin"])]
    pub passphrase_file: Option<PathBuf>,

    /// Read workspace-key passphrase from stdin (<= 4 KiB)
    #[arg(long, conflicts_with_all = ["passphrase", "passphrase_file"])]
    pub passphrase_stdin: bool,

    /// Maximum transport timeout in seconds (1..=60)
    #[arg(long, default_value_t = crate::core::domain::DEFAULT_RELAY_TIMEOUT_SECS)]
    pub timeout: u64,

    /// Periodic fallback slot poll interval in seconds (5..=300; default 30)
    #[arg(long, default_value_t = crate::core::domain::DEFAULT_WATCH_FALLBACK_POLL_SECS)]
    pub fallback_secs: u64,

    /// Emit live watcher events as newline-delimited JSON (NDJSON)
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct SyncExportArgs {
    /// Destination file path for the encrypted sync bundle (<= 64 MiB)
    #[arg(long)]
    pub out: PathBuf,

    /// Optional passphrase to unlock a passphrase-protected workspace key (or set ARLOG_PASSPHRASE)
    #[arg(long, allow_hyphen_values = true, conflicts_with_all = ["passphrase_file", "passphrase_stdin"])]
    pub passphrase: Option<String>,

    /// Read workspace-key passphrase from a regular owner-only file (<= 4 KiB)
    #[arg(long, conflicts_with_all = ["passphrase", "passphrase_stdin"])]
    pub passphrase_file: Option<PathBuf>,

    /// Read workspace-key passphrase from stdin (<= 4 KiB)
    #[arg(long, conflicts_with_all = ["passphrase", "passphrase_file"])]
    pub passphrase_stdin: bool,

    /// Emit export summary as pretty JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct SyncImportArgs {
    /// Source encrypted sync bundle file path (<= 64 MiB)
    #[arg(long = "in")]
    pub input: PathBuf,

    /// Optional passphrase to unlock a passphrase-protected workspace key (or set ARLOG_PASSPHRASE)
    #[arg(long, allow_hyphen_values = true, conflicts_with_all = ["passphrase_file", "passphrase_stdin"])]
    pub passphrase: Option<String>,

    /// Read workspace-key passphrase from a regular owner-only file (<= 4 KiB)
    #[arg(long, conflicts_with_all = ["passphrase", "passphrase_stdin"])]
    pub passphrase_file: Option<PathBuf>,

    /// Read workspace-key passphrase from stdin (<= 4 KiB)
    #[arg(long, conflicts_with_all = ["passphrase", "passphrase_file"])]
    pub passphrase_stdin: bool,

    /// Verify and plan sync actions without mutating .arlog/
    #[arg(long)]
    pub dry_run: bool,

    /// Emit import summary as pretty JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct ServeArgs {
    #[command(subcommand)]
    pub command: ServeCommand,
}

#[derive(Debug, Subcommand)]
pub enum ServeCommand {
    /// One-time local bootstrap of a workspace and its root Ed25519 public key on this relay host
    Bootstrap(ServeBootstrapArgs),
    /// Inspect local relay storage telemetry and bootstrapped workspaces (read-only)
    Status(ServeStatusArgs),
    /// Run the zero-knowledge HTTP/1.1 + SSE live sync relay server in the foreground
    Run(ServeRunArgs),
}

#[derive(Debug, Args)]
pub struct ServeRunArgs {
    /// Relay data directory storing workspace metadata and opaque encrypted snapshots
    #[arg(long)]
    pub data_dir: PathBuf,

    /// Socket address to bind (IP:port; default loopback 127.0.0.1:8787)
    #[arg(long, default_value = crate::core::domain::DEFAULT_RELAY_BIND_ADDR)]
    pub bind: String,

    /// Total relay storage quota in bytes (minimum 1 MiB, default 2 GiB)
    #[arg(long, default_value_t = crate::core::domain::DEFAULT_RELAY_QUOTA_BYTES)]
    pub quota_bytes: u64,

    /// Maximum request and transfer timeout in seconds (1..=60)
    #[arg(long, default_value_t = crate::core::domain::DEFAULT_RELAY_TIMEOUT_SECS)]
    pub timeout: u64,
}

#[derive(Debug, Args)]
pub struct ServeBootstrapArgs {
    /// Relay data directory storing workspace metadata and opaque encrypted snapshots
    #[arg(long)]
    pub data_dir: PathBuf,

    /// Workspace ULID (26-character Crockford uppercase ULID) to bootstrap
    #[arg(long)]
    pub workspace_id: String,

    /// Canonical 43-character base64url Ed25519 public key of the workspace root authority
    #[arg(long, allow_hyphen_values = true)]
    pub root_pubkey: String,

    /// Total relay storage quota in bytes (minimum 1 MiB, default 2 GiB)
    #[arg(long, default_value_t = crate::core::domain::DEFAULT_RELAY_QUOTA_BYTES)]
    pub quota_bytes: u64,

    /// Emit bootstrap metadata as pretty JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct ServeStatusArgs {
    /// Relay data directory to inspect
    #[arg(long)]
    pub data_dir: PathBuf,

    /// Total relay storage quota in bytes (minimum 1 MiB, default 2 GiB)
    #[arg(long, default_value_t = crate::core::domain::DEFAULT_RELAY_QUOTA_BYTES)]
    pub quota_bytes: u64,

    /// Emit relay status as pretty JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct SuiteArgs {
    #[command(subcommand)]
    pub command: SuiteCommand,
}

#[derive(Debug, Subcommand)]
pub enum SuiteCommand {
    /// List configured proof suites and mark the active required completion suite
    List {
        /// Emit suites as pretty JSON
        #[arg(long)]
        json: bool,
    },
    /// Show the ordered steps of a named proof suite
    Show(SuiteShowArgs),
    /// Append a step to a proof suite (or create/replace it) under exclusive lock + auto-seal
    Add(SuiteAddArgs),
    /// Remove a named proof suite under exclusive lock + auto-seal
    Remove(SuiteRemoveArgs),
}

#[derive(Debug, Args)]
pub struct SuiteShowArgs {
    /// Proof suite name
    pub name: String,

    /// Emit suite definition as pretty JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct SuiteAddArgs {
    /// Proof suite name
    pub name: String,

    /// Optional per-step execution timeout in seconds (1..=3600)
    #[arg(long)]
    pub timeout: Option<u64>,

    /// Overwrite the suite with this single step instead of appending
    #[arg(long)]
    pub replace: bool,

    /// Step program and arguments to execute directly (pass after `--`)
    #[arg(required = true, last = true)]
    pub cmd: Vec<String>,
}

#[derive(Debug, Args)]
pub struct SuiteRemoveArgs {
    /// Proof suite name to remove
    pub name: String,

    /// Required when removing the active required_completion_suite (also clears required_completion_suite)
    #[arg(long)]
    pub clear_required: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum UntrackedPolicyArg {
    IncludeContent,
    NamesOnly,
    Ignore,
}

impl From<UntrackedPolicyArg> for UntrackedPolicy {
    fn from(value: UntrackedPolicyArg) -> Self {
        match value {
            UntrackedPolicyArg::IncludeContent => Self::IncludeContent,
            UntrackedPolicyArg::NamesOnly => Self::NamesOnly,
            UntrackedPolicyArg::Ignore => Self::Ignore,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ProofEnvModeArg {
    Scrub,
    Inherit,
}

impl From<ProofEnvModeArg> for ProofEnvMode {
    fn from(value: ProofEnvModeArg) -> Self {
        match value {
            ProofEnvModeArg::Scrub => Self::Scrub,
            ProofEnvModeArg::Inherit => Self::Inherit,
        }
    }
}

#[derive(Debug, Args)]
pub struct PolicyArgs {
    #[command(subcommand)]
    pub command: PolicyCommand,
}

#[derive(Debug, Subcommand)]
pub enum PolicyCommand {
    /// Seal current .arlog/config.json digest into the out-of-workspace Tier-2 policy store
    Seal {
        /// Emit seal metadata as pretty JSON
        #[arg(long)]
        json: bool,
    },
    /// Inspect out-of-workspace policy seal status for .arlog/config.json
    Status {
        /// Emit policy seal status as pretty JSON
        #[arg(long)]
        json: bool,
    },
    /// Display active workspace policy configuration and seal status (read-only)
    Show {
        /// Emit active policy configuration as pretty JSON
        #[arg(long)]
        json: bool,
    },
    /// Update scalar/enum workspace policy settings under exclusive lock + auto-seal
    Set(PolicySetArgs),
    /// Manage proof_env passthrough and extra_deny lists under exclusive lock + auto-seal
    Env(PolicyEnvArgs),
    /// Manage denied_arg_patterns under exclusive lock + auto-seal
    DeniedArgs(PolicyDeniedArgsArgs),
    /// Manage extra_watched_paths under exclusive lock + auto-seal
    WatchedPaths(PolicyWatchedPathsArgs),
}

#[derive(Debug, Args)]
pub struct PolicySetArgs {
    /// Set required_completion_suite to an existing suite name
    #[arg(long, conflicts_with = "clear_required_suite")]
    pub required_suite: Option<String>,

    /// Clear required_completion_suite (sets it to null)
    #[arg(long, conflicts_with = "required_suite")]
    pub clear_required_suite: bool,

    /// Restrict agent proofs to declared proof suites only (true|false)
    #[arg(long)]
    pub suite_only: Option<bool>,

    /// Require Git working-tree binding on all completion proofs (true|false)
    #[arg(long)]
    pub require_git_binding: Option<bool>,

    /// Require proof environment fingerprint to match local host/toolchain (true|false)
    #[arg(long)]
    pub require_local_env_proof: Option<bool>,

    /// Allow tasks to reuse clean-tree proofs from other tasks on the same session & branch (true|false)
    #[arg(long)]
    pub allow_cross_task_proof_reuse: Option<bool>,

    /// Set Git untracked file hashing policy
    #[arg(long, value_enum, conflicts_with = "clear_git_untracked_policy")]
    pub git_untracked_policy: Option<UntrackedPolicyArg>,

    /// Reset git_untracked_policy to default (include_content)
    #[arg(long, conflicts_with = "git_untracked_policy")]
    pub clear_git_untracked_policy: bool,

    /// Set proof environment scrubbing mode (scrub|inherit)
    #[arg(long, value_enum)]
    pub proof_env_mode: Option<ProofEnvModeArg>,

    /// Set default display timezone offset (e.g. +07:00, -05:00, UTC)
    #[arg(long, allow_hyphen_values = true, conflicts_with = "clear_display_tz")]
    pub display_tz: Option<String>,

    /// Clear display_tz (reverts to UTC default)
    #[arg(long, conflicts_with = "display_tz")]
    pub clear_display_tz: bool,

    /// Set maximum captured output bytes for GREEN proofs (0 or 256..=16384)
    #[arg(long, conflicts_with = "clear_green_output_max_bytes")]
    pub green_output_max_bytes: Option<usize>,

    /// Reset green_output_max_bytes to default (16384)
    #[arg(long, conflicts_with = "green_output_max_bytes")]
    pub clear_green_output_max_bytes: bool,

    /// Set workspace file lock acquisition timeout in seconds (1..=60)
    #[arg(long)]
    pub lock_timeout_secs: Option<u64>,
}

impl PolicySetArgs {
    pub fn has_any_change(&self) -> bool {
        self.required_suite.is_some()
            || self.clear_required_suite
            || self.suite_only.is_some()
            || self.require_git_binding.is_some()
            || self.require_local_env_proof.is_some()
            || self.allow_cross_task_proof_reuse.is_some()
            || self.git_untracked_policy.is_some()
            || self.clear_git_untracked_policy
            || self.proof_env_mode.is_some()
            || self.display_tz.is_some()
            || self.clear_display_tz
            || self.green_output_max_bytes.is_some()
            || self.clear_green_output_max_bytes
            || self.lock_timeout_secs.is_some()
    }
}

#[derive(Debug, Args)]
pub struct PolicyEnvArgs {
    #[command(subcommand)]
    pub command: PolicyEnvCommand,
}

#[derive(Debug, Subcommand)]
pub enum PolicyEnvCommand {
    /// Add an environment variable name to proof_env.passthrough
    AddPassthrough {
        /// Exact ASCII environment variable name
        key: String,
    },
    /// Remove an environment variable name from proof_env.passthrough
    RemovePassthrough {
        /// Exact ASCII environment variable name
        key: String,
    },
    /// Add a literal or single-wildcard pattern to proof_env.extra_deny
    AddDeny {
        /// Exact name or leading/trailing `*` pattern (e.g. AWS_*, *_TOKEN)
        pattern: String,
    },
    /// Remove a pattern from proof_env.extra_deny
    RemoveDeny {
        /// Pattern to remove
        pattern: String,
    },
}

#[derive(Debug, Args)]
pub struct PolicyDeniedArgsArgs {
    #[command(subcommand)]
    pub command: PolicyDeniedArgsCommand,
}

#[derive(Debug, Subcommand)]
pub enum PolicyDeniedArgsCommand {
    /// Add a denied argument pattern to denied_arg_patterns
    Add {
        /// Argument token or space-separated token sequence (e.g. --no-run)
        #[arg(allow_hyphen_values = true)]
        pattern: String,
    },
    /// Remove a pattern from denied_arg_patterns
    Remove {
        /// Pattern to remove
        #[arg(allow_hyphen_values = true)]
        pattern: String,
    },
}

#[derive(Debug, Args)]
pub struct PolicyWatchedPathsArgs {
    #[command(subcommand)]
    pub command: PolicyWatchedPathsCommand,
}

#[derive(Debug, Subcommand)]
pub enum PolicyWatchedPathsCommand {
    /// Add a relative workspace file path to extra_watched_paths
    Add {
        /// Relative file path inside workspace root
        path: String,
    },
    /// Remove a path from extra_watched_paths
    Remove {
        /// Relative file path to remove
        path: String,
    },
}
