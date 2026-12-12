use std::io::Write;
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::adapters::outbound::crypto::resolve_keystore_dir;
use crate::adapters::outbound::{
    SyncRemoteStore, compute_workspace_remote_key, parse_relay_url, read_env_relay_normalized,
    redact_relay_url,
};
use crate::core::domain::{
    ResolvedSyncTarget, SyncRemoteSource, SyncRemotesFile, SyncTarget, is_bidi_char,
    resolve_relay_only_target, resolve_sync_target, validate_git_remote_name,
};
use crate::error::ArlogError;

use super::EXIT_OK;
use super::args::{
    SyncRemoteArgs, SyncRemoteClearArgs, SyncRemoteCommand, SyncRemoteSetArgs, SyncRemoteShowArgs,
};
use super::workspace::discover_workspace_root;

#[derive(Debug, Serialize)]
struct RedactedSyncTargetView {
    kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    remote: Option<String>,
}

impl RedactedSyncTargetView {
    fn from_target(target: &SyncTarget) -> Self {
        match target {
            SyncTarget::Relay { url } => Self {
                kind: "relay",
                url: Some(redact_relay_url(url)),
                remote: None,
            },
            SyncTarget::Git { remote } => Self {
                kind: "git",
                url: None,
                remote: Some(remote.clone()),
            },
        }
    }

    fn display_text(&self) -> String {
        match self.kind {
            "relay" => format!("relay {}", self.url.as_deref().unwrap_or("")),
            _ => format!("git remote `{}`", self.remote.as_deref().unwrap_or("")),
        }
    }
}

#[derive(Debug, Serialize)]
struct WorkspaceRemoteView {
    workspace_root: String,
    target: Option<RedactedSyncTargetView>,
    disable_git_fallback: Option<bool>,
}

#[derive(Debug, Serialize)]
struct SyncRemoteShowReport {
    config_path: String,
    workspace_root: Option<String>,
    active_target: Option<RedactedSyncTargetView>,
    active_source: String,
    effective_disable_git_fallback: bool,
    env_relay: Option<String>,
    workspace: Option<WorkspaceRemoteView>,
    global_default: Option<RedactedSyncTargetView>,
    global_disable_git_fallback: bool,
    total_saved_workspaces: usize,
}

#[derive(Debug, Serialize)]
struct SyncRemoteSetReport {
    scope: &'static str,
    workspace_root: Option<String>,
    target: Option<RedactedSyncTargetView>,
    disable_git_fallback: Option<bool>,
    effective_disable_git_fallback: bool,
    config_path: String,
}

#[derive(Debug, Serialize)]
struct SyncRemoteClearReport {
    scope: &'static str,
    workspace_root: Option<String>,
    cleared: bool,
    removed_workspaces: usize,
    config_path: String,
}

pub(crate) fn handle_sync_remote<WOut: Write>(
    args: SyncRemoteArgs,
    cwd: &Path,
    workspace_override: Option<&Path>,
    stdout: &mut WOut,
) -> Result<u8, ArlogError> {
    match args.command {
        SyncRemoteCommand::Set(set_args) => {
            handle_sync_remote_set(set_args, cwd, workspace_override, stdout)
        }
        SyncRemoteCommand::Show(show_args) => {
            handle_sync_remote_show(show_args, cwd, workspace_override, stdout)
        }
        SyncRemoteCommand::Clear(clear_args) => {
            handle_sync_remote_clear(clear_args, cwd, workspace_override, stdout)
        }
    }
}

pub(crate) fn resolve_workspace_sync_target(
    workspace_root: &Path,
    cli_relay: Option<&str>,
    cli_remote: Option<&str>,
) -> Result<ResolvedSyncTarget, ArlogError> {
    if cli_relay.is_some() && cli_remote.is_some() {
        return Err(ArlogError::InvalidInput {
            field: "--relay",
            reason: "--relay and --remote are mutually exclusive",
        });
    }
    if let Some(raw_relay) = cli_relay {
        let ep = parse_relay_url(raw_relay)?;
        return Ok(ResolvedSyncTarget {
            target: SyncTarget::Relay {
                url: ep.normalized_url,
            },
            source: SyncRemoteSource::CliFlag,
        });
    }
    if let Some(remote) = cli_remote {
        validate_git_remote_name(remote)?;
        return Ok(ResolvedSyncTarget {
            target: SyncTarget::Git {
                remote: remote.to_owned(),
            },
            source: SyncRemoteSource::CliFlag,
        });
    }
    if let Some(env_relay) = read_env_relay_normalized()? {
        return Ok(ResolvedSyncTarget {
            target: SyncTarget::Relay { url: env_relay },
            source: SyncRemoteSource::EnvVar,
        });
    }
    let keystore_dir = resolve_keystore_dir()?;
    let store = SyncRemoteStore::open(&keystore_dir, Some(workspace_root))?;
    let cfg = store.load()?;
    let (_, ws_key) = compute_workspace_remote_key(workspace_root)?;
    resolve_sync_target(None, None, None, &cfg, Some(&ws_key))
}

pub(crate) fn resolve_workspace_relay_only(
    workspace_root: &Path,
    cli_relay: Option<&str>,
    command_name: &'static str,
) -> Result<(String, SyncRemoteSource), ArlogError> {
    if let Some(raw_relay) = cli_relay {
        let ep = parse_relay_url(raw_relay)?;
        return Ok((ep.normalized_url, SyncRemoteSource::CliFlag));
    }
    if let Some(env_relay) = read_env_relay_normalized()? {
        return Ok((env_relay, SyncRemoteSource::EnvVar));
    }
    let keystore_dir = resolve_keystore_dir()?;
    let store = SyncRemoteStore::open(&keystore_dir, Some(workspace_root))?;
    let cfg = store.load()?;
    let (_, ws_key) = compute_workspace_remote_key(workspace_root)?;
    resolve_relay_only_target(None, None, &cfg, Some(&ws_key), command_name)
}

pub(crate) fn preflight_workspace_default_target(workspace_root: &Path) -> Result<(), ArlogError> {
    let keystore_dir = resolve_keystore_dir()?;
    let store = SyncRemoteStore::open(&keystore_dir, Some(workspace_root))?;
    store.preflight_set_workspace(workspace_root)
}

pub(crate) fn persist_workspace_default_target(
    workspace_root: &Path,
    target: SyncTarget,
) -> Result<(), ArlogError> {
    let keystore_dir = resolve_keystore_dir()?;
    let store = SyncRemoteStore::open(&keystore_dir, Some(workspace_root))?;
    let _ = store.set_workspace(workspace_root, Some(target), None)?;
    Ok(())
}

fn handle_sync_remote_set<WOut: Write>(
    args: SyncRemoteSetArgs,
    cwd: &Path,
    workspace_override: Option<&Path>,
    stdout: &mut WOut,
) -> Result<u8, ArlogError> {
    let target = match (args.relay, args.remote) {
        (Some(raw_relay), None) => {
            let ep = parse_relay_url(&raw_relay)?;
            Some(SyncTarget::Relay {
                url: ep.normalized_url,
            })
        }
        (None, Some(remote)) => {
            validate_git_remote_name(&remote)?;
            Some(SyncTarget::Git { remote })
        }
        (None, None) => None,
        (Some(_), Some(_)) => {
            return Err(ArlogError::InvalidInput {
                field: "--relay",
                reason: "--relay and --remote are mutually exclusive",
            });
        }
    };
    let disable_git_fallback = if args.disable_git_fallback {
        Some(true)
    } else if args.allow_git_fallback {
        Some(false)
    } else {
        None
    };

    let keystore_dir = resolve_keystore_dir()?;
    let (scope, ws_root_display, updated_cfg, config_path, ws_key) = if args.global {
        let opt_ws = try_discover_optional_workspace(cwd, workspace_override)?;
        let store = SyncRemoteStore::open(&keystore_dir, opt_ws.as_deref())?;
        let cfg = store.set_global(target.clone(), disable_git_fallback)?;
        ("global", None, cfg, store.config_path(), None)
    } else {
        let root = discover_workspace_root(cwd, workspace_override)?;
        let (canonical_ws, ws_key) = compute_workspace_remote_key(&root)?;
        let store = SyncRemoteStore::open(&keystore_dir, Some(&root))?;
        let cfg = store.set_workspace(&root, target.clone(), disable_git_fallback)?;
        (
            "workspace",
            Some(sanitize_display_path(&canonical_ws)),
            cfg,
            store.config_path(),
            Some(ws_key),
        )
    };

    let (stored_target, stored_disable) = if args.global {
        (
            updated_cfg.global_default.as_ref(),
            Some(updated_cfg.global_disable_git_fallback),
        )
    } else {
        let entry = ws_key
            .as_deref()
            .and_then(|k| updated_cfg.workspaces.get(k));
        (
            entry.and_then(|e| e.target.as_ref()),
            entry.and_then(|e| e.disable_git_fallback),
        )
    };

    let report = SyncRemoteSetReport {
        scope,
        workspace_root: ws_root_display,
        target: stored_target.map(RedactedSyncTargetView::from_target),
        disable_git_fallback: stored_disable,
        effective_disable_git_fallback: updated_cfg
            .effective_disable_git_fallback(ws_key.as_deref()),
        config_path: config_path.display().to_string(),
    };

    if args.json {
        write_pretty_json(stdout, &report, "serialize sync remote set report")?;
    } else {
        let target_desc = report
            .target
            .as_ref()
            .map(RedactedSyncTargetView::display_text)
            .unwrap_or_else(|| "unchanged (none)".to_owned());
        writeln!(
            stdout,
            "SAVED {} sync remote default: {target_desc} (disable_git_fallback: {})",
            report.scope, report.effective_disable_git_fallback
        )
        .map_err(|source| ArlogError::Io {
            context: "write sync remote set summary",
            source,
        })?;
        if let Some(ws) = &report.workspace_root {
            writeln!(stdout, "  workspace: {ws}").map_err(|source| ArlogError::Io {
                context: "write sync remote set summary",
                source,
            })?;
        }
    }

    Ok(EXIT_OK)
}

fn handle_sync_remote_show<WOut: Write>(
    args: SyncRemoteShowArgs,
    cwd: &Path,
    workspace_override: Option<&Path>,
    stdout: &mut WOut,
) -> Result<u8, ArlogError> {
    let workspace_root = try_discover_optional_workspace(cwd, workspace_override)?;
    let env_relay = read_env_relay_normalized()?;
    let keystore_dir = resolve_keystore_dir()?;
    let store = SyncRemoteStore::open(&keystore_dir, workspace_root.as_deref())?;
    let cfg: SyncRemotesFile = store.load()?;

    let (ws_display, ws_key) = match workspace_root.as_deref() {
        Some(root) => {
            let (canon, key) = compute_workspace_remote_key(root)?;
            (Some(sanitize_display_path(&canon)), Some(key))
        }
        None => (None, None),
    };

    let (active_target, active_source) =
        match resolve_sync_target(None, None, env_relay.as_deref(), &cfg, ws_key.as_deref()) {
            Ok(resolved) => (
                Some(RedactedSyncTargetView::from_target(&resolved.target)),
                resolved.source.as_str().to_owned(),
            ),
            Err(ArlogError::SyncRemoteNotConfigured { .. }) => (None, "not_configured".to_owned()),
            Err(err) => return Err(err),
        };

    let ws_view = ws_key
        .as_deref()
        .and_then(|k| cfg.workspaces.get(k))
        .map(|entry| WorkspaceRemoteView {
            workspace_root: entry.workspace_root.clone(),
            target: entry
                .target
                .as_ref()
                .map(RedactedSyncTargetView::from_target),
            disable_git_fallback: entry.disable_git_fallback,
        });

    let report = SyncRemoteShowReport {
        config_path: store.config_path().display().to_string(),
        workspace_root: ws_display,
        active_target,
        active_source,
        effective_disable_git_fallback: cfg.effective_disable_git_fallback(ws_key.as_deref()),
        env_relay: env_relay.as_deref().map(redact_relay_url),
        workspace: ws_view,
        global_default: cfg
            .global_default
            .as_ref()
            .map(RedactedSyncTargetView::from_target),
        global_disable_git_fallback: cfg.global_disable_git_fallback,
        total_saved_workspaces: cfg.workspaces.len(),
    };

    if args.json {
        write_pretty_json(stdout, &report, "serialize sync remote show report")?;
    } else {
        let active_desc = report
            .active_target
            .as_ref()
            .map(RedactedSyncTargetView::display_text)
            .unwrap_or_else(|| "none (git fallback disabled)".to_owned());
        writeln!(
            stdout,
            "Active sync remote: {active_desc} [source: {}]",
            report.active_source
        )
        .map_err(|source| ArlogError::Io {
            context: "write sync remote show summary",
            source,
        })?;
        writeln!(
            stdout,
            "  global default: {} (disable_git_fallback: {})",
            report
                .global_default
                .as_ref()
                .map(RedactedSyncTargetView::display_text)
                .unwrap_or_else(|| "none".to_owned()),
            report.global_disable_git_fallback
        )
        .map_err(|source| ArlogError::Io {
            context: "write sync remote show summary",
            source,
        })?;
        if let Some(ws_root) = &report.workspace_root {
            let ws_target = report
                .workspace
                .as_ref()
                .and_then(|w| w.target.as_ref())
                .map(RedactedSyncTargetView::display_text)
                .unwrap_or_else(|| "none (inherits global)".to_owned());
            let ws_disable = report
                .workspace
                .as_ref()
                .and_then(|w| w.disable_git_fallback)
                .map(|b| b.to_string())
                .unwrap_or_else(|| "inherit".to_owned());
            writeln!(
                stdout,
                "  workspace override ({ws_root}): {ws_target} (disable_git_fallback: {ws_disable})"
            )
            .map_err(|source| ArlogError::Io {
                context: "write sync remote show summary",
                source,
            })?;
        }
        if let Some(env_url) = &report.env_relay {
            writeln!(stdout, "  ARLOG_RELAY env override: {env_url}").map_err(|source| {
                ArlogError::Io {
                    context: "write sync remote show summary",
                    source,
                }
            })?;
        }
    }

    Ok(EXIT_OK)
}

fn handle_sync_remote_clear<WOut: Write>(
    args: SyncRemoteClearArgs,
    cwd: &Path,
    workspace_override: Option<&Path>,
    stdout: &mut WOut,
) -> Result<u8, ArlogError> {
    let keystore_dir = resolve_keystore_dir()?;
    let report = if args.global {
        let opt_ws = try_discover_optional_workspace(cwd, workspace_override)?;
        let store = SyncRemoteStore::open(&keystore_dir, opt_ws.as_deref())?;
        let (_, cleared) = store.clear_global()?;
        SyncRemoteClearReport {
            scope: "global",
            workspace_root: None,
            cleared,
            removed_workspaces: 0,
            config_path: store.config_path().display().to_string(),
        }
    } else if args.all_workspaces {
        let opt_ws = try_discover_optional_workspace(cwd, workspace_override)?;
        let store = SyncRemoteStore::open(&keystore_dir, opt_ws.as_deref())?;
        let (_, removed) = store.clear_all_workspaces()?;
        SyncRemoteClearReport {
            scope: "all_workspaces",
            workspace_root: None,
            cleared: removed > 0,
            removed_workspaces: removed,
            config_path: store.config_path().display().to_string(),
        }
    } else {
        let root = discover_workspace_root(cwd, workspace_override)?;
        let (canonical_ws, _) = compute_workspace_remote_key(&root)?;
        let store = SyncRemoteStore::open(&keystore_dir, Some(&root))?;
        let (_, cleared) = store.clear_workspace(&root)?;
        SyncRemoteClearReport {
            scope: "workspace",
            workspace_root: Some(sanitize_display_path(&canonical_ws)),
            cleared,
            removed_workspaces: usize::from(cleared),
            config_path: store.config_path().display().to_string(),
        }
    };

    if args.json {
        write_pretty_json(stdout, &report, "serialize sync remote clear report")?;
    } else if report.scope == "all_workspaces" {
        writeln!(
            stdout,
            "CLEARED {} saved workspace sync remote override(s)",
            report.removed_workspaces
        )
        .map_err(|source| ArlogError::Io {
            context: "write sync remote clear summary",
            source,
        })?;
    } else if report.cleared {
        writeln!(stdout, "CLEARED {} sync remote default", report.scope).map_err(|source| {
            ArlogError::Io {
                context: "write sync remote clear summary",
                source,
            }
        })?;
    } else {
        writeln!(stdout, "NO {} sync remote default was set", report.scope).map_err(|source| {
            ArlogError::Io {
                context: "write sync remote clear summary",
                source,
            }
        })?;
    }

    Ok(EXIT_OK)
}

fn sanitize_display_path(path: &Path) -> String {
    path.to_string_lossy()
        .chars()
        .filter(|c| !c.is_control() && !is_bidi_char(*c))
        .collect()
}

fn try_discover_optional_workspace(
    cwd: &Path,
    workspace_override: Option<&Path>,
) -> Result<Option<PathBuf>, ArlogError> {
    if workspace_override.is_some() {
        return discover_workspace_root(cwd, workspace_override).map(Some);
    }
    match discover_workspace_root(cwd, None) {
        Ok(root) => Ok(Some(root)),
        Err(ArlogError::NotInitialized) => Ok(None),
        Err(err) => Err(err),
    }
}

fn write_pretty_json<T: Serialize, WOut: Write>(
    stdout: &mut WOut,
    value: &T,
    context: &'static str,
) -> Result<(), ArlogError> {
    let json = serde_json::to_string_pretty(value)
        .map_err(|source| ArlogError::Serialization { context, source })?;
    writeln!(stdout, "{json}").map_err(|source| ArlogError::Io { context, source })
}
