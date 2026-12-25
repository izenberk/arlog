use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use tempfile::NamedTempFile;

use crate::adapters::outbound::filestore::io::{open_regular_file_nofollow, sync_dir};
use crate::core::domain::{DEFAULT_BRANCH, Event, MAX_EVENT_BYTES, validate_serialized_event_size};
use crate::error::ArlogError;

pub const MAX_QUARANTINE_BYTES: usize = 1_048_576;
pub const MAX_FORK_DEPTH: usize = 64;
pub const MAX_LINE_READ_BYTES: usize = MAX_EVENT_BYTES + 2;

const BASE_SEGMENT_NAME: &str = "events.jsonl";
const PART_PREFIX: &str = "events.part";
const PART_SUFFIX: &str = ".jsonl";

#[derive(Debug)]
pub struct TornTailInfo {
    pub segment_path: PathBuf,
    pub valid_prefix_bytes: u64,
    pub tail_len_bytes: u64,
}

#[derive(Debug)]
pub enum SegmentAnomaly {
    TornTail(TornTailInfo),
    MidLogCorruption { byte_offset: u64, reason: String },
}

#[derive(Debug)]
pub struct SegmentScan {
    pub events: Vec<Event>,
    pub anomaly: Option<SegmentAnomaly>,
    pub valid_end_offset: u64,
}

#[derive(Debug, Clone)]
pub struct AppendLocation {
    pub segment_index: u64,
    pub end_byte_offset: u64,
    pub path: PathBuf,
}

pub fn segment_path_for_index(branch_dir: &Path, index: u64) -> PathBuf {
    if index <= 1 {
        branch_dir.join(BASE_SEGMENT_NAME)
    } else {
        branch_dir.join(format!("{PART_PREFIX}{index}{PART_SUFFIX}"))
    }
}

pub fn parse_segment_index(file_name: &str) -> Option<u64> {
    if file_name == BASE_SEGMENT_NAME {
        return Some(1);
    }
    let middle = file_name
        .strip_prefix(PART_PREFIX)?
        .strip_suffix(PART_SUFFIX)?;
    if middle.is_empty() || middle.starts_with('0') || !middle.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let index = middle.parse::<u64>().ok()?;
    (index >= 2).then_some(index)
}

pub fn list_segments(branch_dir: &Path) -> Result<Vec<(u64, PathBuf)>, ArlogError> {
    let mut segments = Vec::new();
    let entries = fs::read_dir(branch_dir).map_err(|source| ArlogError::Io {
        context: "read branch segments directory",
        source,
    })?;
    for entry in entries {
        let entry = entry.map_err(|source| ArlogError::Io {
            context: "read branch directory entry",
            source,
        })?;
        let name = entry.file_name();
        if let Some(name_str) = name.to_str()
            && let Some(index) = parse_segment_index(name_str)
        {
            let ftype = entry.file_type().map_err(|source| ArlogError::Io {
                context: "stat branch segment entry",
                source,
            })?;
            if ftype.is_symlink() || !ftype.is_file() {
                return Err(ArlogError::CorruptLedger {
                    branch: DEFAULT_BRANCH.to_owned(),
                    seq: None,
                    reason: format!(
                        "symlink or non-regular file detected at ledger segment `{}`",
                        entry.path().display()
                    ),
                });
            }
            segments.push((index, entry.path()));
        }
    }
    segments.sort_by_key(|(idx, _)| *idx);
    Ok(segments)
}

pub fn scan_segment(path: &Path, is_last_segment: bool) -> Result<SegmentScan, ArlogError> {
    scan_segment_from_offset(path, 0, is_last_segment)
}

pub fn scan_segment_from_offset(
    path: &Path,
    start_offset: u64,
    is_last_segment: bool,
) -> Result<SegmentScan, ArlogError> {
    let (file, file_len) = open_regular_file_nofollow(path, "open ledger segment")?;
    scan_segment_from_opened_file(file, file_len, path, start_offset, is_last_segment)
}

pub(crate) fn scan_segment_from_opened_file(
    mut file: File,
    file_len: u64,
    path: &Path,
    start_offset: u64,
    is_last_segment: bool,
) -> Result<SegmentScan, ArlogError> {
    if start_offset > file_len {
        return Err(ArlogError::CorruptLedger {
            branch: DEFAULT_BRANCH.to_owned(),
            seq: None,
            reason: format!(
                "segment start offset {start_offset} exceeds segment length {file_len}"
            ),
        });
    }
    if start_offset == file_len {
        return Ok(SegmentScan {
            events: Vec::new(),
            anomaly: None,
            valid_end_offset: file_len,
        });
    }
    if start_offset > 0 {
        file.seek(SeekFrom::Start(start_offset))
            .map_err(|source| ArlogError::Io {
                context: "seek ledger segment to checkpoint offset",
                source,
            })?;
    }

    let mut reader = BufReader::new(file);
    let mut events = Vec::new();
    let mut offset: u64 = start_offset;
    let mut line_buf = Vec::new();

    while offset < file_len {
        line_buf.clear();
        let bytes_read = (&mut reader)
            .take(MAX_LINE_READ_BYTES as u64)
            .read_until(b'\n', &mut line_buf)
            .map_err(|source| ArlogError::Io {
                context: "read bounded JSONL line",
                source,
            })? as u64;

        if bytes_read == 0 {
            break;
        }

        let after_read = offset.saturating_add(bytes_read);
        let ends_with_newline = line_buf.ends_with(b"\n");

        if !ends_with_newline {
            if is_last_segment && !remaining_contains_newline_with_trailing_bytes(&mut reader)? {
                return Ok(SegmentScan {
                    events,
                    anomaly: Some(SegmentAnomaly::TornTail(TornTailInfo {
                        segment_path: path.to_path_buf(),
                        valid_prefix_bytes: offset,
                        tail_len_bytes: file_len.saturating_sub(offset),
                    })),
                    valid_end_offset: offset,
                });
            }
            return Ok(SegmentScan {
                events,
                anomaly: Some(SegmentAnomaly::MidLogCorruption {
                    byte_offset: offset,
                    reason: "unterminated or oversized (>64 KB) line in middle of log".to_owned(),
                }),
                valid_end_offset: offset,
            });
        }

        let trimmed = trim_line_endings(&line_buf);
        let parse_res = if trimmed.len() > MAX_EVENT_BYTES {
            Err("serialized line exceeds 64 KB cap".to_owned())
        } else {
            serde_json::from_slice::<Event>(trimmed).map_err(|e| format!("invalid JSON: {e}"))
        };

        match parse_res {
            Ok(ev) => {
                events.push(ev);
                offset = after_read;
            }
            Err(reason) => {
                // Only classify a newline-terminated final line as a recoverable crash TornTail
                // when the bytes are syntactically invalid/truncated JSON. Complete, valid JSON
                // that fails Event schema/enum decoding (e.g., removed v1.3 variants) must fail
                // closed as MidLogCorruption -> CorruptLedger.
                let is_complete_valid_json = trimmed.len() <= MAX_EVENT_BYTES
                    && serde_json::from_slice::<serde_json::Value>(trimmed).is_ok();
                if is_last_segment && after_read == file_len && !is_complete_valid_json {
                    return Ok(SegmentScan {
                        events,
                        anomaly: Some(SegmentAnomaly::TornTail(TornTailInfo {
                            segment_path: path.to_path_buf(),
                            valid_prefix_bytes: offset,
                            tail_len_bytes: bytes_read,
                        })),
                        valid_end_offset: offset,
                    });
                }
                return Ok(SegmentScan {
                    events,
                    anomaly: Some(SegmentAnomaly::MidLogCorruption {
                        byte_offset: offset,
                        reason,
                    }),
                    valid_end_offset: offset,
                });
            }
        }
    }

    Ok(SegmentScan {
        events,
        anomaly: None,
        valid_end_offset: offset,
    })
}

fn trim_line_endings(buf: &[u8]) -> &[u8] {
    let without_lf = buf.strip_suffix(b"\n").unwrap_or(buf);
    without_lf.strip_suffix(b"\r").unwrap_or(without_lf)
}

fn remaining_contains_newline_with_trailing_bytes<R: Read>(
    reader: &mut R,
) -> Result<bool, ArlogError> {
    let mut chunk = [0u8; 8_192];
    let mut saw_newline = false;
    loop {
        let n = reader.read(&mut chunk).map_err(|source| ArlogError::Io {
            context: "scan trailing oversized line",
            source,
        })?;
        if n == 0 {
            return Ok(false);
        }
        let slice = &chunk[..n];
        if saw_newline {
            return Ok(true);
        }
        if let Some(pos) = slice.iter().position(|&b| b == b'\n') {
            if pos + 1 < n {
                return Ok(true);
            }
            saw_newline = true;
        }
    }
}

pub fn append_line_with_rotation(
    branch_dir: &Path,
    line_bytes: &[u8],
    rotation_bytes: u64,
) -> Result<AppendLocation, ArlogError> {
    validate_serialized_event_size(line_bytes)?;
    if line_bytes.contains(&b'\n') || line_bytes.contains(&b'\r') {
        return Err(ArlogError::InvalidInput {
            field: "serialized_line",
            reason: "must be single-line JSON without embedded newlines",
        });
    }

    let segments = list_segments(branch_dir)?;
    let (active_idx, active_path) = match segments.last() {
        Some((idx, path)) => (*idx, path.clone()),
        None => (1, segment_path_for_index(branch_dir, 1)),
    };

    let current_size = fs::metadata(&active_path).map(|m| m.len()).unwrap_or(0);
    let record_len = (line_bytes.len() as u64).saturating_add(1);
    let (target_index, target_path) =
        if current_size > 0 && current_size.saturating_add(record_len) > rotation_bytes {
            let next_idx = active_idx.saturating_add(1);
            let next_path = segment_path_for_index(branch_dir, next_idx);
            let created = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&next_path)
                .map_err(|source| ArlogError::Io {
                    context: "create rotated log segment",
                    source,
                })?;
            created.sync_all().map_err(|source| ArlogError::Io {
                context: "sync rotated log segment",
                source,
            })?;
            sync_dir(branch_dir)?;
            (next_idx, next_path)
        } else {
            (active_idx, active_path)
        };

    let created_new = !target_path.exists();
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&target_path)
        .map_err(|source| ArlogError::Io {
            context: "open active ledger segment for append",
            source,
        })?;
    file.write_all(line_bytes)
        .and_then(|()| file.write_all(b"\n"))
        .map_err(|source| ArlogError::Io {
            context: "append serialized event line",
            source,
        })?;
    file.sync_data().map_err(|source| ArlogError::Io {
        context: "fdatasync active ledger segment",
        source,
    })?;
    if created_new {
        sync_dir(branch_dir)?;
    }
    let end_byte_offset = file
        .metadata()
        .map_err(|source| ArlogError::Io {
            context: "stat appended ledger segment",
            source,
        })?
        .len();
    Ok(AppendLocation {
        segment_index: target_index,
        end_byte_offset,
        path: target_path,
    })
}

pub fn quarantine_and_truncate_tail(
    torn: &TornTailInfo,
    quarantine_dir: &Path,
    quarantine_file_name: &str,
) -> Result<u64, ArlogError> {
    fs::create_dir_all(quarantine_dir).map_err(|source| ArlogError::Io {
        context: "create quarantine directory",
        source,
    })?;

    let mut seg_file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&torn.segment_path)
        .map_err(|source| ArlogError::Io {
            context: "open segment for torn-tail quarantine",
            source,
        })?;

    seg_file
        .seek(SeekFrom::Start(torn.valid_prefix_bytes))
        .map_err(|source| ArlogError::Io {
            context: "seek to torn-tail offset",
            source,
        })?;

    let dest_path = quarantine_dir.join(quarantine_file_name);
    let mut tmp = NamedTempFile::new_in(quarantine_dir).map_err(|source| ArlogError::Io {
        context: "create quarantine temp file",
        source,
    })?;

    let copied = io::copy(
        &mut (&mut seg_file).take(MAX_QUARANTINE_BYTES as u64),
        tmp.as_file_mut(),
    )
    .map_err(|source| ArlogError::Io {
        context: "copy torn-tail fragment to quarantine",
        source,
    })?;

    tmp.as_file().sync_all().map_err(|source| ArlogError::Io {
        context: "sync quarantine file",
        source,
    })?;
    tmp.persist(&dest_path).map_err(|err| ArlogError::Io {
        context: "persist quarantine file",
        source: err.error,
    })?;
    sync_dir(quarantine_dir)?;

    seg_file
        .set_len(torn.valid_prefix_bytes)
        .map_err(|source| ArlogError::Io {
            context: "truncate segment to last valid newline",
            source,
        })?;
    seg_file.sync_all().map_err(|source| ArlogError::Io {
        context: "sync truncated segment",
        source,
    })?;

    Ok(copied)
}
