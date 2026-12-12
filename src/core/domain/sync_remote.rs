use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::core::domain::bounds::{
    MAX_RELAY_URL_BYTES, MAX_SYNC_REMOTE_PATH_BYTES, MAX_SYNC_REMOTE_WORKSPACES,
    SYNC_REMOTES_SCHEMA_VERSION_V1, contains_bidi_char, is_lowercase_hex, validate_git_remote_name,
};
use crate::error::ArlogError;

pub const DEFAULT_LEGACY_GIT_REMOTE: &str = "origin";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SyncTarget {
    Relay { url: String },
    Git { remote: String },
}

impl SyncTarget {
    pub fn display_label(&self) -> String {
        match self {
            Self::Relay { url } => format!("relay ({url})"),
            Self::Git { remote } => format!("git ({remote})"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncRemoteSource {
    CliFlag,
    EnvVar,
    WorkspaceDefault,
    GlobalDefault,
    LegacyGitOrigin,
}

impl SyncRemoteSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CliFlag => "cli_flag",
            Self::EnvVar => "env_var",
            Self::WorkspaceDefault => "workspace_default",
            Self::GlobalDefault => "global_default",
            Self::LegacyGitOrigin => "legacy_git_origin",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceSyncRemoteEntry {
    pub workspace_root: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<SyncTarget>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disable_git_fallback: Option<bool>,
}

impl WorkspaceSyncRemoteEntry {
    pub fn is_empty(&self) -> bool {
        self.target.is_none() && self.disable_git_fallback.is_none()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncRemotesFile {
    pub schema_version: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub global_default: Option<SyncTarget>,
    #[serde(default)]
    pub global_disable_git_fallback: bool,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub workspaces: BTreeMap<String, WorkspaceSyncRemoteEntry>,
}

impl Default for SyncRemotesFile {
    fn default() -> Self {
        Self {
            schema_version: SYNC_REMOTES_SCHEMA_VERSION_V1,
            global_default: None,
            global_disable_git_fallback: false,
            workspaces: BTreeMap::new(),
        }
    }
}

impl SyncRemotesFile {
    pub fn effective_disable_git_fallback(&self, workspace_key: Option<&str>) -> bool {
        workspace_key
            .and_then(|key| self.workspaces.get(key))
            .and_then(|entry| entry.disable_git_fallback)
            .unwrap_or(self.global_disable_git_fallback)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ResolvedSyncTarget {
    pub target: SyncTarget,
    pub source: SyncRemoteSource,
}

fn validate_relay_input_basic(field: &'static str, raw: &str) -> Result<(), ArlogError> {
    if raw.is_empty()
        || raw.len() > MAX_RELAY_URL_BYTES
        || raw.chars().any(|c| c.is_control() || c.is_whitespace())
        || contains_bidi_char(raw)
    {
        return Err(ArlogError::InvalidInput {
            field,
            reason: "relay URL must be non-empty, <= 256 bytes, without whitespace, control, or BiDi characters",
        });
    }
    Ok(())
}

fn validate_sync_target<F>(target: &SyncTarget, validate_relay_url: &F) -> Result<(), ArlogError>
where
    F: Fn(&str) -> Result<String, ArlogError>,
{
    match target {
        SyncTarget::Relay { url } => {
            if url.is_empty() || url.len() > MAX_RELAY_URL_BYTES {
                return Err(ArlogError::SyncRemoteConfigInvalid {
                    reason: format!("stored relay URL must be 1..={MAX_RELAY_URL_BYTES} bytes"),
                });
            }
            let normalized =
                validate_relay_url(url).map_err(|err| ArlogError::SyncRemoteConfigInvalid {
                    reason: format!("stored relay URL is invalid: {err}"),
                })?;
            if normalized != *url {
                return Err(ArlogError::SyncRemoteConfigInvalid {
                    reason: format!(
                        "stored relay URL `{url}` is not canonical (expected `{normalized}`)"
                    ),
                });
            }
            Ok(())
        }
        SyncTarget::Git { remote } => {
            validate_git_remote_name(remote).map_err(|err| ArlogError::SyncRemoteConfigInvalid {
                reason: format!("stored Git remote name is invalid: {err}"),
            })
        }
    }
}

pub fn validate_sync_remotes_file<F>(
    file: &SyncRemotesFile,
    validate_relay_url: F,
) -> Result<(), ArlogError>
where
    F: Fn(&str) -> Result<String, ArlogError>,
{
    if file.schema_version != SYNC_REMOTES_SCHEMA_VERSION_V1 {
        return Err(ArlogError::SyncRemoteConfigInvalid {
            reason: format!(
                "unsupported sync_remotes.json schema_version {} (expected {SYNC_REMOTES_SCHEMA_VERSION_V1})",
                file.schema_version
            ),
        });
    }
    if file.workspaces.len() > MAX_SYNC_REMOTE_WORKSPACES {
        return Err(ArlogError::SyncRemoteConfigInvalid {
            reason: format!(
                "sync_remotes.json contains {} workspace entries (max {MAX_SYNC_REMOTE_WORKSPACES})",
                file.workspaces.len()
            ),
        });
    }
    if let Some(target) = &file.global_default {
        validate_sync_target(target, &validate_relay_url)?;
    }
    for (ws_key, entry) in &file.workspaces {
        if ws_key.len() != 64 || !is_lowercase_hex(ws_key) {
            return Err(ArlogError::SyncRemoteConfigInvalid {
                reason: "sync_remotes.json workspace key must be 64 lowercase hex characters"
                    .to_owned(),
            });
        }
        if entry.workspace_root.is_empty()
            || entry.workspace_root.len() > MAX_SYNC_REMOTE_PATH_BYTES
            || entry.workspace_root.chars().any(char::is_control)
            || contains_bidi_char(&entry.workspace_root)
        {
            return Err(ArlogError::SyncRemoteConfigInvalid {
                reason: format!(
                    "workspace_root must be non-empty, <= {MAX_SYNC_REMOTE_PATH_BYTES} bytes, and free of control or BiDi characters"
                ),
            });
        }
        if let Some(target) = &entry.target {
            validate_sync_target(target, &validate_relay_url)?;
        }
    }
    Ok(())
}

/// Resolves the sync target for commands supporting both relay and Git transports
/// (`sync push`, `sync pull`, `sync status`).
///
/// Precedence:
/// 1. Explicit CLI flag (`cli_relay` or `cli_remote`, caller must enforce mutual exclusion)
/// 2. `ARLOG_RELAY` environment variable (already validated/normalized by caller)
/// 3. Per-workspace saved default
/// 4. Machine-global saved default
/// 5. Legacy Git `origin` fallback (unless effective `disable_git_fallback` is true)
pub fn resolve_sync_target(
    cli_relay: Option<&str>,
    cli_remote: Option<&str>,
    env_relay: Option<&str>,
    config: &SyncRemotesFile,
    workspace_key: Option<&str>,
) -> Result<ResolvedSyncTarget, ArlogError> {
    if cli_relay.is_some() && cli_remote.is_some() {
        return Err(ArlogError::InvalidInput {
            field: "--relay",
            reason: "--relay and --remote are mutually exclusive",
        });
    }
    if let Some(url) = cli_relay {
        validate_relay_input_basic("--relay", url)?;
        return Ok(ResolvedSyncTarget {
            target: SyncTarget::Relay {
                url: url.to_owned(),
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
    if let Some(url) = env_relay {
        validate_relay_input_basic("ARLOG_RELAY", url)?;
        return Ok(ResolvedSyncTarget {
            target: SyncTarget::Relay {
                url: url.to_owned(),
            },
            source: SyncRemoteSource::EnvVar,
        });
    }
    if let Some(target) = workspace_key
        .and_then(|key| config.workspaces.get(key))
        .and_then(|entry| entry.target.as_ref())
    {
        return Ok(ResolvedSyncTarget {
            target: target.clone(),
            source: SyncRemoteSource::WorkspaceDefault,
        });
    }
    if let Some(target) = &config.global_default {
        return Ok(ResolvedSyncTarget {
            target: target.clone(),
            source: SyncRemoteSource::GlobalDefault,
        });
    }
    if config.effective_disable_git_fallback(workspace_key) {
        return Err(ArlogError::SyncRemoteNotConfigured {
            reason: "no sync remote configured and git fallback is disabled (run `arlog sync remote set --relay <URL>` or pass `--relay` / `--remote`)".to_owned(),
        });
    }
    Ok(ResolvedSyncTarget {
        target: SyncTarget::Git {
            remote: DEFAULT_LEGACY_GIT_REMOTE.to_owned(),
        },
        source: SyncRemoteSource::LegacyGitOrigin,
    })
}

/// Resolves a relay URL for relay-only commands (`sync watch`, `machine enroll`).
/// Fails closed if the resolved default is a Git remote or unset.
pub fn resolve_relay_only_target(
    cli_relay: Option<&str>,
    env_relay: Option<&str>,
    config: &SyncRemotesFile,
    workspace_key: Option<&str>,
    command_name: &'static str,
) -> Result<(String, SyncRemoteSource), ArlogError> {
    if let Some(url) = cli_relay {
        validate_relay_input_basic("--relay", url)?;
        return Ok((url.to_owned(), SyncRemoteSource::CliFlag));
    }
    if let Some(url) = env_relay {
        validate_relay_input_basic("ARLOG_RELAY", url)?;
        return Ok((url.to_owned(), SyncRemoteSource::EnvVar));
    }
    if let Some(target) = workspace_key
        .and_then(|key| config.workspaces.get(key))
        .and_then(|entry| entry.target.as_ref())
    {
        return match target {
            SyncTarget::Relay { url } => Ok((url.clone(), SyncRemoteSource::WorkspaceDefault)),
            SyncTarget::Git { remote } => Err(ArlogError::SyncRemoteNotConfigured {
                reason: format!(
                    "`{command_name}` requires a relay URL, but this workspace's default target is Git remote `{remote}` (pass `--relay <URL>` or run `arlog sync remote set --relay <URL>`)"
                ),
            }),
        };
    }
    if let Some(target) = &config.global_default {
        return match target {
            SyncTarget::Relay { url } => Ok((url.clone(), SyncRemoteSource::GlobalDefault)),
            SyncTarget::Git { remote } => Err(ArlogError::SyncRemoteNotConfigured {
                reason: format!(
                    "`{command_name}` requires a relay URL, but the global default target is Git remote `{remote}` (pass `--relay <URL>` or run `arlog sync remote set --global --relay <URL>`)"
                ),
            }),
        };
    }
    Err(ArlogError::SyncRemoteNotConfigured {
        reason: format!(
            "`{command_name}` requires a relay URL (pass `--relay <URL>`, set `ARLOG_RELAY`, or run `arlog sync remote set --global --relay <URL>`)"
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok_relay_validator(raw: &str) -> Result<String, ArlogError> {
        if raw.starts_with("http://") {
            Ok(raw.to_owned())
        } else {
            Err(ArlogError::InvalidInput {
                field: "relay",
                reason: "must start with http://",
            })
        }
    }

    fn ws_key(byte: u8) -> String {
        format!("{byte:02x}").repeat(32)
    }

    #[test]
    fn oracle_1_full_precedence_matrix() {
        let key_a = ws_key(0xaa);
        let key_b = ws_key(0xbb);
        let mut cfg = SyncRemotesFile {
            global_default: Some(SyncTarget::Relay {
                url: "http://10.0.0.1:8787".to_owned(),
            }),
            ..SyncRemotesFile::default()
        };
        cfg.workspaces.insert(
            key_a.clone(),
            WorkspaceSyncRemoteEntry {
                workspace_root: "/ws/a".to_owned(),
                target: Some(SyncTarget::Git {
                    remote: "upstream".to_owned(),
                }),
                disable_git_fallback: None,
            },
        );

        // 1. CLI relay beats everything.
        let r = resolve_sync_target(
            Some("http://127.0.0.1:9000"),
            None,
            Some("http://10.0.0.2:8787"),
            &cfg,
            Some(&key_a),
        )
        .unwrap();
        assert_eq!(r.source, SyncRemoteSource::CliFlag);
        assert_eq!(
            r.target,
            SyncTarget::Relay {
                url: "http://127.0.0.1:9000".to_owned()
            }
        );

        // 1b. CLI git remote beats env/workspace/global.
        let r = resolve_sync_target(
            None,
            Some("mirror"),
            Some("http://10.0.0.2:8787"),
            &cfg,
            Some(&key_a),
        )
        .unwrap();
        assert_eq!(r.source, SyncRemoteSource::CliFlag);
        assert_eq!(
            r.target,
            SyncTarget::Git {
                remote: "mirror".to_owned()
            }
        );

        // 2. Env var beats workspace & global defaults.
        let r = resolve_sync_target(None, None, Some("http://10.0.0.2:8787"), &cfg, Some(&key_a))
            .unwrap();
        assert_eq!(r.source, SyncRemoteSource::EnvVar);
        assert_eq!(
            r.target,
            SyncTarget::Relay {
                url: "http://10.0.0.2:8787".to_owned()
            }
        );

        // 3. Workspace default beats global default.
        let r = resolve_sync_target(None, None, None, &cfg, Some(&key_a)).unwrap();
        assert_eq!(r.source, SyncRemoteSource::WorkspaceDefault);
        assert_eq!(
            r.target,
            SyncTarget::Git {
                remote: "upstream".to_owned()
            }
        );

        // 4. Global default applies when workspace has no override.
        let r = resolve_sync_target(None, None, None, &cfg, Some(&key_b)).unwrap();
        assert_eq!(r.source, SyncRemoteSource::GlobalDefault);
        assert_eq!(
            r.target,
            SyncTarget::Relay {
                url: "http://10.0.0.1:8787".to_owned()
            }
        );

        // 5. Legacy Git origin fallback when unconfigured and disable_git_fallback == false.
        let empty = SyncRemotesFile::default();
        let r = resolve_sync_target(None, None, None, &empty, Some(&key_b)).unwrap();
        assert_eq!(r.source, SyncRemoteSource::LegacyGitOrigin);
        assert_eq!(
            r.target,
            SyncTarget::Git {
                remote: "origin".to_owned()
            }
        );
    }

    #[test]
    fn oracle_1_disable_git_fallback_and_override() {
        let key_a = ws_key(0xaa);
        let mut cfg = SyncRemotesFile {
            global_disable_git_fallback: true,
            ..SyncRemotesFile::default()
        };
        let err = resolve_sync_target(None, None, None, &cfg, Some(&key_a)).unwrap_err();
        assert!(matches!(err, ArlogError::SyncRemoteNotConfigured { .. }));

        // Explicit --remote still works even when disable_git_fallback is true.
        let r = resolve_sync_target(None, Some("origin"), None, &cfg, Some(&key_a)).unwrap();
        assert_eq!(r.source, SyncRemoteSource::CliFlag);

        // Workspace disable_git_fallback = Some(false) overrides global true.
        cfg.workspaces.insert(
            key_a.clone(),
            WorkspaceSyncRemoteEntry {
                workspace_root: "/ws/a".to_owned(),
                target: None,
                disable_git_fallback: Some(false),
            },
        );
        let r = resolve_sync_target(None, None, None, &cfg, Some(&key_a)).unwrap();
        assert_eq!(r.source, SyncRemoteSource::LegacyGitOrigin);
    }

    #[test]
    fn oracle_1_relay_only_rejects_git_defaults_and_unset() {
        let key_a = ws_key(0xaa);
        let key_b = ws_key(0xbb);
        let mut cfg = SyncRemotesFile {
            global_default: Some(SyncTarget::Relay {
                url: "http://10.0.0.1:8787".to_owned(),
            }),
            ..SyncRemotesFile::default()
        };
        cfg.workspaces.insert(
            key_a.clone(),
            WorkspaceSyncRemoteEntry {
                workspace_root: "/ws/a".to_owned(),
                target: Some(SyncTarget::Git {
                    remote: "origin".to_owned(),
                }),
                disable_git_fallback: None,
            },
        );

        // Workspace Git override fails closed for relay-only commands (does NOT silently skip to global!).
        let err =
            resolve_relay_only_target(None, None, &cfg, Some(&key_a), "sync watch").unwrap_err();
        assert!(matches!(err, ArlogError::SyncRemoteNotConfigured { .. }));

        // Workspace without override inherits global relay.
        let (url, src) =
            resolve_relay_only_target(None, None, &cfg, Some(&key_b), "sync watch").unwrap();
        assert_eq!(url, "http://10.0.0.1:8787");
        assert_eq!(src, SyncRemoteSource::GlobalDefault);

        // Unset config fails closed.
        let err = resolve_relay_only_target(
            None,
            None,
            &SyncRemotesFile::default(),
            Some(&key_b),
            "machine enroll",
        )
        .unwrap_err();
        assert!(matches!(err, ArlogError::SyncRemoteNotConfigured { .. }));
    }

    #[test]
    fn oracle_6_validate_rejects_bad_schema_caps_and_non_canonical_url() {
        let mut cfg = SyncRemotesFile::default();
        assert!(validate_sync_remotes_file(&cfg, ok_relay_validator).is_ok());

        cfg.schema_version = 99;
        assert!(matches!(
            validate_sync_remotes_file(&cfg, ok_relay_validator),
            Err(ArlogError::SyncRemoteConfigInvalid { .. })
        ));

        let mut over_cap = SyncRemotesFile::default();
        for i in 0..=MAX_SYNC_REMOTE_WORKSPACES {
            over_cap.workspaces.insert(
                format!("{i:064x}"),
                WorkspaceSyncRemoteEntry {
                    workspace_root: format!("/ws/{i}"),
                    target: None,
                    disable_git_fallback: Some(true),
                },
            );
        }
        assert!(matches!(
            validate_sync_remotes_file(&over_cap, ok_relay_validator),
            Err(ArlogError::SyncRemoteConfigInvalid { .. })
        ));

        let non_canon = SyncRemotesFile {
            global_default: Some(SyncTarget::Relay {
                url: "http://10.0.0.1:8787/".to_owned(),
            }),
            ..SyncRemotesFile::default()
        };
        let err = validate_sync_remotes_file(&non_canon, |_| Ok("http://10.0.0.1:8787".to_owned()))
            .unwrap_err();
        assert!(matches!(err, ArlogError::SyncRemoteConfigInvalid { .. }));

        // Bad hex key, BiDi in workspace_root, and invalid Git remote name all fail closed.
        let mut bad_key = SyncRemotesFile::default();
        bad_key.workspaces.insert(
            "NOT_HEX".to_owned(),
            WorkspaceSyncRemoteEntry {
                workspace_root: "/ws/a".to_owned(),
                target: None,
                disable_git_fallback: Some(true),
            },
        );
        assert!(matches!(
            validate_sync_remotes_file(&bad_key, ok_relay_validator),
            Err(ArlogError::SyncRemoteConfigInvalid { .. })
        ));

        let mut bidi_ws = SyncRemotesFile::default();
        bidi_ws.workspaces.insert(
            ws_key(0x01),
            WorkspaceSyncRemoteEntry {
                workspace_root: "/ws/evil\u{202E}txt".to_owned(),
                target: None,
                disable_git_fallback: Some(true),
            },
        );
        assert!(matches!(
            validate_sync_remotes_file(&bidi_ws, ok_relay_validator),
            Err(ArlogError::SyncRemoteConfigInvalid { .. })
        ));

        let bad_git = SyncRemotesFile {
            global_default: Some(SyncTarget::Git {
                remote: "../evil".to_owned(),
            }),
            ..SyncRemotesFile::default()
        };
        assert!(matches!(
            validate_sync_remotes_file(&bad_git, ok_relay_validator),
            Err(ArlogError::SyncRemoteConfigInvalid { .. })
        ));
    }

    #[test]
    fn redteam_domain_resolver_edge_cases() {
        let empty = SyncRemotesFile::default();
        let key_a = ws_key(0xaa);

        // Mutual exclusion & malformed cli_relay / env_relay fail closed.
        assert!(matches!(
            resolve_sync_target(
                Some("http://127.0.0.1:8787"),
                Some("origin"),
                None,
                &empty,
                None
            ),
            Err(ArlogError::InvalidInput { .. })
        ));
        assert!(matches!(
            resolve_sync_target(Some(""), None, None, &empty, None),
            Err(ArlogError::InvalidInput { .. })
        ));
        assert!(matches!(
            resolve_sync_target(None, None, Some("   "), &empty, None),
            Err(ArlogError::InvalidInput { .. })
        ));
        assert!(matches!(
            resolve_relay_only_target(
                Some("http://127.0.0.1\u{202E}:8787"),
                None,
                &empty,
                None,
                "sync watch"
            ),
            Err(ArlogError::InvalidInput { .. })
        ));

        // Workspace disable_git_fallback = Some(true) overrides global false.
        let mut ws_disable = SyncRemotesFile::default();
        ws_disable.workspaces.insert(
            key_a.clone(),
            WorkspaceSyncRemoteEntry {
                workspace_root: "/ws/a".to_owned(),
                target: None,
                disable_git_fallback: Some(true),
            },
        );
        assert!(matches!(
            resolve_sync_target(None, None, None, &ws_disable, Some(&key_a)),
            Err(ArlogError::SyncRemoteNotConfigured { .. })
        ));

        // resolve_relay_only_target: CliFlag, EnvVar, WorkspaceDefault(Relay), and GlobalDefault(Git) rejection.
        let mut cfg = SyncRemotesFile {
            global_default: Some(SyncTarget::Git {
                remote: "origin".to_owned(),
            }),
            ..SyncRemotesFile::default()
        };
        assert!(matches!(
            resolve_relay_only_target(None, None, &cfg, Some(&key_a), "sync watch"),
            Err(ArlogError::SyncRemoteNotConfigured { .. })
        ));
        let (u, s) = resolve_relay_only_target(
            Some("http://127.0.0.1:1"),
            None,
            &cfg,
            Some(&key_a),
            "sync watch",
        )
        .unwrap();
        assert_eq!(u, "http://127.0.0.1:1");
        assert_eq!(s, SyncRemoteSource::CliFlag);

        let (u, s) = resolve_relay_only_target(
            None,
            Some("http://127.0.0.1:2"),
            &cfg,
            Some(&key_a),
            "sync watch",
        )
        .unwrap();
        assert_eq!(u, "http://127.0.0.1:2");
        assert_eq!(s, SyncRemoteSource::EnvVar);

        cfg.workspaces.insert(
            key_a.clone(),
            WorkspaceSyncRemoteEntry {
                workspace_root: "/ws/a".to_owned(),
                target: Some(SyncTarget::Relay {
                    url: "http://127.0.0.1:3".to_owned(),
                }),
                disable_git_fallback: None,
            },
        );
        let (u, s) =
            resolve_relay_only_target(None, None, &cfg, Some(&key_a), "sync watch").unwrap();
        assert_eq!(u, "http://127.0.0.1:3");
        assert_eq!(s, SyncRemoteSource::WorkspaceDefault);
    }
}
