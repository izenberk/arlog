use zeroize::Zeroizing;

use crate::core::domain::{
    AllowlistRule, Config, MAX_ID_BYTES, MAX_PROOF_OUTPUT_BYTES, MAX_PROOF_TIMEOUT_SECS,
    allowlist_rule_permits_command, has_unsafe_windows_path_syntax,
};
use crate::core::ports::Redactor;
use crate::error::ArlogError;

use super::capture::trim_head_safe;
use super::{
    MAX_PROOF_ARG_BYTES, MAX_PROOF_ARGS, MAX_PROOF_TOTAL_ARGV_BYTES, MIN_PROOF_OUTPUT_BYTES,
};

const MAX_CMD_DISPLAY_BYTES: usize = 256;
const MAX_RAW_CMD_DISPLAY_BYTES: usize = 512;

pub(crate) fn validate_allowlist(
    allowlist: Vec<AllowlistRule>,
) -> Result<Vec<AllowlistRule>, ArlogError> {
    let config = Config {
        allowlist,
        ..Config::default()
    };
    config.validate()?;
    Ok(config.allowlist)
}

pub(crate) fn validate_exec_inputs(
    program: &str,
    args: &[&str],
    timeout_secs: u64,
    max_output_bytes: usize,
) -> Result<(), ArlogError> {
    if !(1..=MAX_PROOF_TIMEOUT_SECS).contains(&timeout_secs) {
        return Err(ArlogError::InvalidInput {
            field: "timeout_secs",
            reason: "must be between 1 and 3600 seconds",
        });
    }
    if !(MIN_PROOF_OUTPUT_BYTES..=MAX_PROOF_OUTPUT_BYTES).contains(&max_output_bytes) {
        return Err(ArlogError::InvalidInput {
            field: "max_output_bytes",
            reason: "must be between 256 and 16384 bytes",
        });
    }
    if program.is_empty()
        || program.len() > MAX_ID_BYTES
        || program.contains("..")
        || program.ends_with('/')
        || program.ends_with('\\')
        || has_unsafe_windows_path_syntax(program)
        || program.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(ArlogError::InvalidInput {
            field: "program",
            reason: "must be non-empty, <= 128 bytes, without whitespace, control chars, '..', trailing separator/dot, ADS colon, drive-relative, or UNC prefix",
        });
    }
    if args.len() > MAX_PROOF_ARGS {
        return Err(ArlogError::InvalidInput {
            field: "args",
            reason: "exceeds maximum of 128 arguments",
        });
    }

    let mut total_argv_bytes: usize = 0;
    for arg in args {
        if arg.len() > MAX_PROOF_ARG_BYTES {
            return Err(ArlogError::InvalidInput {
                field: "args",
                reason: "single argument exceeds maximum of 4096 bytes",
            });
        }
        if arg.contains('\0') {
            return Err(ArlogError::InvalidInput {
                field: "args",
                reason: "argument must not contain NUL bytes",
            });
        }
        total_argv_bytes =
            total_argv_bytes
                .checked_add(arg.len())
                .ok_or(ArlogError::InvalidInput {
                    field: "args",
                    reason: "total argument bytes overflow",
                })?;
        if total_argv_bytes > MAX_PROOF_TOTAL_ARGV_BYTES {
            return Err(ArlogError::InvalidInput {
                field: "args",
                reason: "combined arguments exceed maximum of 32768 bytes",
            });
        }
    }

    Ok(())
}

pub(crate) fn match_allowlist<'a>(
    allowlist: &'a [AllowlistRule],
    program: &str,
    args: &[&str],
    redacted_cmd_display: &str,
) -> Result<&'a AllowlistRule, ArlogError> {
    for rule in allowlist {
        if allowlist_rule_permits_command(rule, program, args) {
            return Ok(rule);
        }
    }

    Err(ArlogError::AllowlistDenied {
        cmd: redacted_cmd_display.to_owned(),
    })
}

pub(crate) fn format_redacted_cmd_display<R: Redactor>(
    program: &str,
    args: &[&str],
    redactor: &R,
) -> String {
    let mut raw = Zeroizing::new(String::with_capacity(
        program.len().min(MAX_RAW_CMD_DISPLAY_BYTES),
    ));
    push_bounded(&mut raw, program, MAX_RAW_CMD_DISPLAY_BYTES);
    for arg in args {
        if raw.len() >= MAX_RAW_CMD_DISPLAY_BYTES {
            break;
        }
        push_bounded(&mut raw, " ", MAX_RAW_CMD_DISPLAY_BYTES);
        push_bounded(&mut raw, arg, MAX_RAW_CMD_DISPLAY_BYTES);
    }
    let redacted = redactor.sanitize_text(raw);
    trim_head_safe(&redacted, MAX_CMD_DISPLAY_BYTES).to_owned()
}

fn push_bounded(out: &mut String, piece: &str, max_bytes: usize) {
    let rem = max_bytes.saturating_sub(out.len());
    if rem == 0 {
        return;
    }
    if piece.len() <= rem {
        out.push_str(piece);
        return;
    }
    let mut cut = rem;
    while cut > 0 && !piece.is_char_boundary(cut) {
        cut -= 1;
    }
    if let Some(slice) = piece.get(..cut) {
        out.push_str(slice);
    }
}
