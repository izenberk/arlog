mod allowlist;
pub mod args;
mod audit;
mod handlers;
mod machine;
mod policy;
mod relay;
mod sessions;
mod signals;
pub mod skill;
mod stats;
mod suite;
mod sync;
mod sync_remote;
mod sync_remote_config;
mod sync_watch;
pub mod update;
pub mod workspace;

use std::ffi::OsString;
use std::io::{self, BufRead, Write};
use std::path::Path;

use clap::Parser;
use clap::error::ErrorKind;

use crate::core::domain::{parse_tz_offset_secs, validate_session_id};
use crate::error::ArlogError;

use args::{BranchArgs, BranchCommand, Cli, Command};

pub const EXIT_OK: u8 = 0;
pub const EXIT_ERROR: u8 = 1;
pub const EXIT_USAGE: u8 = 2;
pub const EXIT_INTEGRITY: u8 = 3;

pub const MAX_WORKSPACE_WALK_DEPTH: usize = 64;
pub const MAX_MCP_JSON_BYTES: usize = 1_048_576;
pub const DEFAULT_TAIL_LIMIT: usize = 20;
pub const DEFAULT_TAIL_POLL_MS: u64 = 250;
pub const MIN_TAIL_POLL_MS: u64 = 50;
pub const MAX_TAIL_POLL_MS: u64 = 5_000;
pub const DEFAULT_HANDOFF_TAIL_LIMIT: usize = 10;
pub const DEFAULT_CLI_ACTOR: &str = "dev";

pub(crate) struct CliContext<'a> {
    pub cwd: &'a Path,
    pub workspace_override: Option<&'a Path>,
    pub branch_override: Option<&'a str>,
    pub tz_flag: Option<&'a str>,
}

pub fn run_cli<I, T, WOut, WErr>(
    args_iter: I,
    cwd: &Path,
    stdout: &mut WOut,
    stderr: &mut WErr,
) -> u8
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
    WOut: Write,
    WErr: Write,
{
    run_cli_with_stdin(args_iter, cwd, io::empty(), stdout, stderr)
}

pub fn run_cli_with_stdin<I, T, RIn, WOut, WErr>(
    args_iter: I,
    cwd: &Path,
    mut stdin: RIn,
    stdout: &mut WOut,
    stderr: &mut WErr,
) -> u8
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
    RIn: BufRead,
    WOut: Write,
    WErr: Write,
{
    let cli = match Cli::try_parse_from(args_iter) {
        Ok(cli) => cli,
        Err(err) => {
            let kind = err.kind();
            let rendered = err.to_string();
            if matches!(kind, ErrorKind::DisplayHelp | ErrorKind::DisplayVersion) {
                let _ = write!(stdout, "{rendered}");
                return EXIT_OK;
            }
            let _ = write!(stderr, "{rendered}");
            return EXIT_USAGE;
        }
    };

    let workspace_override = cli.workspace.as_deref();
    let branch_override = cli.branch.as_deref();
    let session_override = cli.session.as_deref();
    let tz_flag = cli.tz.as_deref();

    if let Some(sid) = session_override
        && let Err(err) =
            validate_session_id(sid).and_then(|()| validate_session_flag_allowed(&cli.command))
    {
        let code = map_error_to_exit_code(&err);
        let _ = writeln!(stderr, "error: {err}");
        return code;
    }

    let result = match cli.command {
        Command::Init(init_args) => handlers::handle_init(
            init_args,
            cwd,
            workspace_override,
            branch_override,
            tz_flag,
            stdout,
            stderr,
        ),
        Command::Suite(suite_args) => suite::handle_suite(
            suite_args,
            cwd,
            workspace_override,
            branch_override,
            tz_flag,
            stdout,
            stderr,
        ),
        Command::Policy(policy_args) => policy::handle_policy(
            policy_args,
            cwd,
            workspace_override,
            branch_override,
            tz_flag,
            stdout,
            stderr,
        ),
        Command::Mcp(mcp_args) => match resolve_cli_or_env_tz(tz_flag) {
            Ok(tz_override) => {
                return handlers::handle_mcp(
                    mcp_args,
                    handlers::McpLaunchContext {
                        cwd,
                        workspace_override,
                        branch_override,
                        tz_override,
                    },
                    stdin,
                    stdout,
                    stderr,
                );
            }
            Err(err) => {
                let code = map_error_to_exit_code(&err);
                let _ = writeln!(stderr, "error: {err}");
                return code;
            }
        },
        Command::Skill(skill_args) => skill::handle_skill(
            skill_args,
            cwd,
            workspace_override,
            branch_override,
            tz_flag,
            stdout,
        ),
        Command::Machine(machine_args) => machine::handle_machine(
            machine_args,
            cwd,
            workspace_override,
            branch_override,
            tz_flag,
            &mut stdin,
            stdout,
        ),
        Command::Key(key_args) => machine::handle_key(
            key_args,
            cwd,
            workspace_override,
            branch_override,
            tz_flag,
            &mut stdin,
            stdout,
        ),
        Command::Sync(sync_args) => sync::handle_sync(
            sync_args,
            CliContext {
                cwd,
                workspace_override,
                branch_override,
                tz_flag,
            },
            &mut stdin,
            stdout,
            stderr,
        ),
        Command::Serve(serve_args) => relay::handle_serve(
            serve_args,
            workspace_override,
            branch_override,
            tz_flag,
            stdout,
            stderr,
        ),
        Command::Update(update_args) => {
            return match update::handle_update(
                update_args,
                workspace_override,
                branch_override,
                tz_flag,
                stdout,
            ) {
                Ok(code) => code,
                Err(err) => {
                    let _ = writeln!(stderr, "error: {err}");
                    err.exit_code()
                }
            };
        }
        other => match resolve_cli_or_env_tz(tz_flag).and_then(|tz_override| {
            handlers::open_runtime_with_session(
                cwd,
                workspace_override,
                tz_override,
                session_override,
            )
        }) {
            Ok(rt) => match other {
                Command::Goal(a) => handlers::handle_goal(a, &rt, branch_override, stdout),
                Command::Prove(a) => {
                    handlers::handle_prove(a, &rt, branch_override, stdout, stderr)
                }
                Command::Status(a) => handlers::handle_status(a, &rt, branch_override, stdout),
                Command::Report(a) => handlers::handle_report(a, &rt, branch_override, stdout),
                Command::Tail(a) => handlers::handle_tail(a, &rt, branch_override, stdout, stderr),
                Command::Stats(a) => stats::handle_stats(a, &rt, branch_override, stdout),
                Command::Audit(a) => audit::handle_audit(a, &rt, branch_override, stdout),
                Command::Show(a) => audit::handle_show(a, &rt, branch_override, stdout),
                Command::ProofDetail(a) => {
                    audit::handle_proof_detail(a, &rt, branch_override, stdout)
                }
                Command::Verify => handlers::handle_verify(&rt, branch_override, stdout),
                Command::Replay(a) => handlers::handle_replay(a, &rt, branch_override, stdout),
                Command::Fork(a) => handlers::handle_fork(a, &rt, branch_override, stdout),
                Command::Decide(a) => handlers::handle_decide(a, &rt, branch_override, stdout),
                Command::Approve(a) => {
                    handlers::handle_approve(a, &rt, branch_override, stdout, stderr)
                }
                Command::Revoke(a) => handlers::handle_revoke(a, &rt, branch_override, stdout),
                Command::Unhalt(a) => handlers::handle_unhalt(a, &rt, branch_override, stdout),
                Command::Allowlist(a) => {
                    allowlist::handle_allowlist(a, &rt, branch_override, stdout, stderr)
                }
                Command::Session(a) => handlers::handle_session(a, &rt, branch_override, stdout),
                Command::Branch(a) => sessions::handle_branch(a, &rt, branch_override, stdout),
                Command::Claim(a) => handlers::handle_claim(a, &rt, branch_override, stdout),
                Command::Init(_)
                | Command::Suite(_)
                | Command::Policy(_)
                | Command::Mcp(_)
                | Command::Machine(_)
                | Command::Key(_)
                | Command::Sync(_)
                | Command::Serve(_)
                | Command::Skill(_)
                | Command::Update(_) => {
                    unreachable!()
                }
            },
            Err(err) => Err(err),
        },
    };

    match result {
        Ok(code) => code,
        Err(err) => {
            let code = map_error_to_exit_code(&err);
            let _ = writeln!(stderr, "error: {err}");
            code
        }
    }
}

fn validate_session_flag_allowed(cmd: &Command) -> Result<(), ArlogError> {
    match cmd {
        Command::Status(args) if args.write_session_md => Err(ArlogError::InvalidInput {
            field: "session",
            reason: "`--session` cannot be combined with `--write-session-md` (read-only mode)",
        }),
        Command::Status(_) => Ok(()),
        Command::Report(args) if args.write => Err(ArlogError::InvalidInput {
            field: "session",
            reason: "`--session` cannot be combined with `report --write` (read-only mode)",
        }),
        Command::Report(_) => Ok(()),
        Command::Tail(args) if args.follow => Err(ArlogError::InvalidInput {
            field: "session",
            reason: "`--session` cannot be combined with `tail --follow` (read-only mode)",
        }),
        Command::Tail(_) => Ok(()),
        Command::Stats(_)
        | Command::Audit(_)
        | Command::Show(_)
        | Command::ProofDetail(_)
        | Command::Verify
        | Command::Replay(_)
        | Command::Branch(BranchArgs {
            command: BranchCommand::List(_),
        }) => Ok(()),
        _ => Err(ArlogError::InvalidInput {
            field: "session",
            reason: "`--session` is only supported on read-only commands (`status`, `report`, `tail`, `stats`, `audit`, `show`, `proof-detail`, `verify`, `replay`, `branch list`)",
        }),
    }
}

fn resolve_cli_or_env_tz(cli_tz: Option<&str>) -> Result<Option<i32>, ArlogError> {
    if let Some(spec) = cli_tz {
        return parse_tz_offset_secs(spec).map(Some);
    }
    if let Ok(env_val) = std::env::var("ARLOG_TZ") {
        let trimmed = env_val.trim();
        if !trimmed.is_empty() {
            return parse_tz_offset_secs(trimmed).map(Some);
        }
    }
    Ok(None)
}

pub fn map_error_to_exit_code(err: &ArlogError) -> u8 {
    match err {
        ArlogError::InvalidInput { .. } => EXIT_USAGE,
        ArlogError::HashChainMismatch { .. }
        | ArlogError::CorruptLedger { .. }
        | ArlogError::BranchHalted { .. }
        | ArlogError::SignatureVerificationFailed { .. }
        | ArlogError::ConfigSealMismatch { .. }
        | ArlogError::SyncCryptoError { .. } => EXIT_INTEGRITY,
        _ => EXIT_ERROR,
    }
}
