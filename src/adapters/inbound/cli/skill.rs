use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use crate::adapters::outbound::filestore::io::atomic_write_bytes;
use crate::core::domain::MAX_EMBEDDED_SKILL_BYTES;
use crate::error::ArlogError;

use super::EXIT_OK;
use super::args::{SkillArgs, SkillCommand, SkillInstallArgs};

pub const EMBEDDED_ARLOG_OPS_SKILL: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/skills/arlog-ops/SKILL.md"
));

const SKILL_DIR_NAME: &str = "arlog-ops";
const SKILL_FILE_NAME: &str = "SKILL.md";

pub(crate) fn handle_skill<WOut: Write>(
    args: SkillArgs,
    cwd: &Path,
    workspace_override: Option<&Path>,
    branch_override: Option<&str>,
    tz_flag: Option<&str>,
    stdout: &mut WOut,
) -> Result<u8, ArlogError> {
    if branch_override.is_some() {
        return Err(ArlogError::InvalidInput {
            field: "branch",
            reason: "`--branch` cannot be specified with `skill`",
        });
    }
    if tz_flag.is_some() {
        return Err(ArlogError::InvalidInput {
            field: "tz",
            reason: "`--tz` cannot be specified with `skill`",
        });
    }

    match args.command {
        SkillCommand::Print => {
            if workspace_override.is_some() {
                return Err(ArlogError::InvalidInput {
                    field: "workspace",
                    reason: "`--workspace` cannot be specified with `skill print`",
                });
            }
            write_checked(stdout, EMBEDDED_ARLOG_OPS_SKILL)?;
            Ok(EXIT_OK)
        }
        SkillCommand::Install(install_args) => {
            if workspace_override.is_some() && !install_args.project {
                return Err(ArlogError::InvalidInput {
                    field: "workspace",
                    reason: "`--workspace` is only supported with `skill install --project`",
                });
            }
            let base_dir = resolve_install_base_dir(&install_args, cwd, workspace_override)?;
            let installed_path = install_skill_to_base(&base_dir, install_args.force)?;
            let msg = format!(
                "Installed arlog-ops skill to {}\n",
                installed_path.display()
            );
            write_checked(stdout, &msg)?;
            Ok(EXIT_OK)
        }
    }
}

fn resolve_install_base_dir(
    args: &SkillInstallArgs,
    cwd: &Path,
    workspace_override: Option<&Path>,
) -> Result<PathBuf, ArlogError> {
    if let Some(dir) = &args.dir {
        if dir.as_os_str().is_empty() {
            return Err(ArlogError::InvalidInput {
                field: "dir",
                reason: "target directory must not be empty",
            });
        }
        return Ok(dir.clone());
    }
    if args.project {
        let root = workspace_override.unwrap_or(cwd);
        return Ok(root.join(".agents").join("skills"));
    }
    let home = resolve_home_dir()?;
    if args.claude {
        return Ok(home.join(".claude").join("skills"));
    }
    if args.codex {
        return Ok(home.join(".codex").join("skills"));
    }
    if args.gemini {
        return Ok(home.join(".gemini").join("config").join("skills"));
    }
    Err(ArlogError::InvalidInput {
        field: "target",
        reason: "must specify one of --dir, --project, --claude, --codex, or --gemini",
    })
}

fn resolve_home_dir() -> Result<PathBuf, ArlogError> {
    for var in ["HOME", "USERPROFILE"] {
        if let Ok(val) = std::env::var(var) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Ok(PathBuf::from(trimmed));
            }
        }
    }
    Err(ArlogError::InvalidInput {
        field: "HOME",
        reason: "home directory environment variable (HOME/USERPROFILE) is unset; use `--dir <PATH>` instead",
    })
}

pub fn install_skill_to_base(base_dir: &Path, force: bool) -> Result<PathBuf, ArlogError> {
    if EMBEDDED_ARLOG_OPS_SKILL.len() > MAX_EMBEDDED_SKILL_BYTES {
        return Err(ArlogError::PayloadLimitExceeded {
            size_bytes: EMBEDDED_ARLOG_OPS_SKILL.len(),
            max_bytes: MAX_EMBEDDED_SKILL_BYTES,
        });
    }

    let skill_dir = base_dir.join(SKILL_DIR_NAME);
    let target_file = skill_dir.join(SKILL_FILE_NAME);

    // Pre-check arlog-ops directory: strictly reject symlinks or non-directory entries.
    match fs::symlink_metadata(&skill_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(ArlogError::InvalidInput {
                    field: "dir",
                    reason: "target `arlog-ops` path is a symlink or non-directory; refusing to write",
                });
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(source) => {
            return Err(ArlogError::Io {
                context: "inspect skill directory",
                source,
            });
        }
    }

    // Pre-check SKILL.md target: strictly reject symlinks/special files even with --force,
    // and fail closed on existing regular files without --force.
    match fs::symlink_metadata(&target_file) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(ArlogError::InvalidInput {
                    field: "target",
                    reason: "target `SKILL.md` is a symlink or special file; refusing to overwrite",
                });
            }
            if !force {
                return Err(ArlogError::Io {
                    context: "install arlog-ops skill (target already exists; pass `--force` to overwrite)",
                    source: io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        format!("{} already exists", target_file.display()),
                    ),
                });
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(source) => {
            return Err(ArlogError::Io {
                context: "inspect target SKILL.md",
                source,
            });
        }
    }

    fs::create_dir_all(&skill_dir).map_err(|source| ArlogError::Io {
        context: "create arlog-ops skill directory",
        source,
    })?;

    // Re-verify post-create that arlog-ops is a real directory (not a symlink).
    let dir_meta = fs::symlink_metadata(&skill_dir).map_err(|source| ArlogError::Io {
        context: "verify skill directory metadata",
        source,
    })?;
    if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
        return Err(ArlogError::InvalidInput {
            field: "dir",
            reason: "target `arlog-ops` path is a symlink or non-directory; refusing to write",
        });
    }

    atomic_write_bytes(
        &skill_dir,
        &target_file,
        EMBEDDED_ARLOG_OPS_SKILL.as_bytes(),
        "install arlog-ops skill",
    )?;

    Ok(target_file)
}

fn write_checked<W: Write>(stdout: &mut W, text: &str) -> Result<(), ArlogError> {
    match stdout
        .write_all(text.as_bytes())
        .and_then(|()| stdout.flush())
    {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        Err(source) => Err(ArlogError::Io {
            context: "write stdout",
            source,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::EMBEDDED_ARLOG_OPS_SKILL;
    use crate::core::domain::MAX_EMBEDDED_SKILL_BYTES;

    #[test]
    fn embedded_skill_is_non_empty_and_within_32kib_budget() {
        assert!(!EMBEDDED_ARLOG_OPS_SKILL.is_empty());
        assert!(
            EMBEDDED_ARLOG_OPS_SKILL.len() <= MAX_EMBEDDED_SKILL_BYTES,
            "embedded skill is {} bytes (max {})",
            EMBEDDED_ARLOG_OPS_SKILL.len(),
            MAX_EMBEDDED_SKILL_BYTES
        );
        assert!(EMBEDDED_ARLOG_OPS_SKILL.contains("name: arlog-ops"));
        assert!(EMBEDDED_ARLOG_OPS_SKILL.contains("arlog allowlist"));
        assert!(EMBEDDED_ARLOG_OPS_SKILL.contains("arlog session new"));
    }
}
