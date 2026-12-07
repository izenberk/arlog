use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use crate::adapters::outbound::filestore::io::atomic_write_bytes;
use crate::core::domain::{MAX_EMBEDDED_CLI_REF_BYTES, MAX_EMBEDDED_CORE_SKILL_BYTES};
use crate::error::ArlogError;

use super::EXIT_OK;
use super::args::{SkillArgs, SkillCommand, SkillInstallArgs};

pub const EMBEDDED_ARLOG_OPS_SKILL: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/skills/arlog-ops/SKILL.md"
));

pub const EMBEDDED_ARLOG_CLI_REF: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/skills/arlog-ops/references/cli.md"
));

const SKILL_DIR_NAME: &str = "arlog-ops";
const SKILL_FILE_NAME: &str = "SKILL.md";
const REFERENCES_DIR_NAME: &str = "references";
const CLI_REF_FILE_NAME: &str = "cli.md";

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
        SkillCommand::Print(print_args) => {
            if workspace_override.is_some() {
                return Err(ArlogError::InvalidInput {
                    field: "workspace",
                    reason: "`--workspace` cannot be specified with `skill print`",
                });
            }
            let content = if print_args.cli_ref {
                EMBEDDED_ARLOG_CLI_REF
            } else {
                EMBEDDED_ARLOG_OPS_SKILL
            };
            write_checked(stdout, content)?;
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
    if EMBEDDED_ARLOG_OPS_SKILL.len() > MAX_EMBEDDED_CORE_SKILL_BYTES {
        return Err(ArlogError::PayloadLimitExceeded {
            size_bytes: EMBEDDED_ARLOG_OPS_SKILL.len(),
            max_bytes: MAX_EMBEDDED_CORE_SKILL_BYTES,
        });
    }
    if EMBEDDED_ARLOG_CLI_REF.len() > MAX_EMBEDDED_CLI_REF_BYTES {
        return Err(ArlogError::PayloadLimitExceeded {
            size_bytes: EMBEDDED_ARLOG_CLI_REF.len(),
            max_bytes: MAX_EMBEDDED_CLI_REF_BYTES,
        });
    }

    let skill_dir = base_dir.join(SKILL_DIR_NAME);
    let target_file = skill_dir.join(SKILL_FILE_NAME);
    let refs_dir = skill_dir.join(REFERENCES_DIR_NAME);
    let cli_ref_file = refs_dir.join(CLI_REF_FILE_NAME);

    // Reject symlinks/non-directories on base_dir and its immediate `.agents` parent if present.
    if let Some(parent) = base_dir.parent()
        && parent.file_name().is_some_and(|n| n == ".agents")
    {
        check_dir_not_symlink(
            parent,
            "dir",
            "target `.agents` path is a symlink or non-directory; refusing to write",
        )?;
    }
    check_dir_not_symlink(
        base_dir,
        "dir",
        "target base directory is a symlink or non-directory; refusing to write",
    )?;
    check_dir_not_symlink(
        &skill_dir,
        "dir",
        "target `arlog-ops` path is a symlink or non-directory; refusing to write",
    )?;
    check_dir_not_symlink(
        &refs_dir,
        "dir",
        "target `arlog-ops/references` path is a symlink or non-directory; refusing to write",
    )?;
    check_file_target(
        &target_file,
        force,
        "target `SKILL.md` is a symlink or special file; refusing to overwrite",
    )?;
    check_file_target(
        &cli_ref_file,
        force,
        "target `references/cli.md` is a symlink or special file; refusing to overwrite",
    )?;

    let cli_ref_existed = fs::symlink_metadata(&cli_ref_file).is_ok();

    fs::create_dir_all(&refs_dir).map_err(|source| ArlogError::Io {
        context: "create arlog-ops skill directory",
        source,
    })?;

    verify_real_dir(
        base_dir,
        "target base directory is a symlink or non-directory; refusing to write",
    )?;
    verify_real_dir(
        &skill_dir,
        "target `arlog-ops` path is a symlink or non-directory; refusing to write",
    )?;
    verify_real_dir(
        &refs_dir,
        "target `arlog-ops/references` path is a symlink or non-directory; refusing to write",
    )?;

    // Write companion CLI reference first so a failure in `references/` never leaves an
    // orphaned/updated `SKILL.md` pointing to a missing reference.
    atomic_write_bytes(
        &refs_dir,
        &cli_ref_file,
        EMBEDDED_ARLOG_CLI_REF.as_bytes(),
        "install arlog-ops CLI reference",
    )?;
    if let Err(err) = atomic_write_bytes(
        &skill_dir,
        &target_file,
        EMBEDDED_ARLOG_OPS_SKILL.as_bytes(),
        "install arlog-ops skill",
    ) {
        if !cli_ref_existed {
            let _ = fs::remove_file(&cli_ref_file);
        }
        return Err(err);
    }

    Ok(target_file)
}

fn check_dir_not_symlink(
    path: &Path,
    field: &'static str,
    reason: &'static str,
) -> Result<(), ArlogError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(ArlogError::InvalidInput { field, reason });
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(ArlogError::Io {
            context: "inspect skill directory",
            source,
        }),
    }
}

fn check_file_target(path: &Path, force: bool, reason: &'static str) -> Result<(), ArlogError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(ArlogError::InvalidInput {
                    field: "target",
                    reason,
                });
            }
            if !force {
                return Err(ArlogError::Io {
                    context: "install arlog-ops skill (target already exists; pass `--force` to overwrite)",
                    source: io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        format!("{} already exists", path.display()),
                    ),
                });
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(ArlogError::Io {
            context: "inspect target skill file",
            source,
        }),
    }
}

fn verify_real_dir(path: &Path, reason: &'static str) -> Result<(), ArlogError> {
    let meta = fs::symlink_metadata(path).map_err(|source| ArlogError::Io {
        context: "verify skill directory metadata",
        source,
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(ArlogError::InvalidInput {
            field: "dir",
            reason,
        });
    }
    Ok(())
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
    use super::{EMBEDDED_ARLOG_CLI_REF, EMBEDDED_ARLOG_OPS_SKILL};
    use crate::core::domain::{MAX_EMBEDDED_CLI_REF_BYTES, MAX_EMBEDDED_CORE_SKILL_BYTES};

    #[test]
    fn embedded_skill_and_cli_ref_are_within_slim_budgets() {
        assert!(!EMBEDDED_ARLOG_OPS_SKILL.is_empty());
        assert!(
            EMBEDDED_ARLOG_OPS_SKILL.len() <= MAX_EMBEDDED_CORE_SKILL_BYTES,
            "embedded core skill is {} bytes (max {})",
            EMBEDDED_ARLOG_OPS_SKILL.len(),
            MAX_EMBEDDED_CORE_SKILL_BYTES
        );
        assert!(EMBEDDED_ARLOG_OPS_SKILL.contains("name: arlog-ops"));
        assert!(EMBEDDED_ARLOG_OPS_SKILL.contains("arlog allowlist"));
        assert!(EMBEDDED_ARLOG_OPS_SKILL.contains("arlog session new"));

        assert!(!EMBEDDED_ARLOG_CLI_REF.is_empty());
        assert!(
            EMBEDDED_ARLOG_CLI_REF.len() <= MAX_EMBEDDED_CLI_REF_BYTES,
            "embedded CLI ref is {} bytes (max {})",
            EMBEDDED_ARLOG_CLI_REF.len(),
            MAX_EMBEDDED_CLI_REF_BYTES
        );
        assert!(EMBEDDED_ARLOG_CLI_REF.contains("arlog claim"));
    }
}
