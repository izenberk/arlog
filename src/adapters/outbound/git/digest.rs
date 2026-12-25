use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

use crate::core::domain::{
    DigestTruncationReason, MAX_DIGEST_TRUNCATED_PATHS, MAX_EXTRA_WATCHED_FILE_BYTES,
    MAX_EXTRA_WATCHED_TOTAL_BYTES, MAX_GIT_HASH_FILE_BYTES, MAX_GIT_HASH_FILES,
    MAX_GIT_HASH_TOTAL_BYTES, MAX_GIT_SUBMODULES, MAX_SYMLINK_RESOLVE_DEPTH, UntrackedPolicy,
    sanitize_truncated_path,
};
use crate::error::ArlogError;

use super::porcelain::PorcelainEntry;

const DOMAIN_TAG: &[u8] = b"arlog-git-tree-v1\0";
const STREAM_CHUNK_BYTES: usize = 8_192;
const MAX_REPORTED_EXTERNAL_SYMLINKS: usize = 16;

#[derive(Debug, Clone, Copy)]
pub(crate) struct DigestCaps {
    pub max_files: usize,
    pub max_file_bytes: usize,
    pub max_total_bytes: usize,
}

impl Default for DigestCaps {
    fn default() -> Self {
        Self {
            max_files: MAX_GIT_HASH_FILES,
            max_file_bytes: MAX_GIT_HASH_FILE_BYTES,
            max_total_bytes: MAX_GIT_HASH_TOTAL_BYTES,
        }
    }
}

pub(crate) struct WorkingTreeDigestResult {
    pub digest: String,
    pub truncated: bool,
    pub truncation_reasons: Vec<DigestTruncationReason>,
    pub truncated_paths: Vec<String>,
    pub external_symlinks: Vec<String>,
}

struct TruncationTracker {
    truncated: bool,
    reasons: BTreeSet<DigestTruncationReason>,
    paths: BTreeSet<String>,
}

impl TruncationTracker {
    fn new(submodules_truncated: bool, tracked_symlinks_truncated: bool) -> Self {
        let mut tracker = Self {
            truncated: submodules_truncated || tracked_symlinks_truncated,
            reasons: BTreeSet::new(),
            paths: BTreeSet::new(),
        };
        if submodules_truncated {
            tracker.reasons.insert(DigestTruncationReason::Submodules);
        }
        if tracked_symlinks_truncated {
            tracker.reasons.insert(DigestTruncationReason::Symlinks);
        }
        tracker
    }

    fn record(&mut self, reason: DigestTruncationReason, path: Option<&str>) {
        self.truncated = true;
        self.reasons.insert(reason);
        if let Some(raw) = path
            && self.paths.len() < MAX_DIGEST_TRUNCATED_PATHS
        {
            self.paths.insert(sanitize_truncated_path(raw));
        }
    }
}

pub(crate) struct DigestInputs<'a> {
    pub git_toplevel: &'a Path,
    pub head_sha: Option<&'a str>,
    pub untracked_policy: UntrackedPolicy,
    pub staged_raw: &'a [u8],
    pub entries: &'a [PorcelainEntry],
    pub tracked_symlinks: &'a [String],
    pub tracked_symlinks_truncated: bool,
    pub submodule_lines: &'a [String],
    pub submodules_truncated: bool,
    pub submodule_truncated_paths: &'a [String],
    pub extra_watched_paths: &'a [String],
    pub caps: DigestCaps,
}

pub(crate) fn compute_working_tree_digest(
    inputs: &DigestInputs<'_>,
) -> Result<WorkingTreeDigestResult, ArlogError> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(DOMAIN_TAG);

    let canonical_toplevel =
        fs::canonicalize(inputs.git_toplevel).unwrap_or_else(|_| inputs.git_toplevel.to_path_buf());

    match inputs.head_sha {
        Some(sha) => {
            hasher.update(b"HEAD\0");
            hash_len_prefixed(&mut hasher, sha.as_bytes());
        }
        None => {
            hasher.update(b"UNBORN\0");
        }
    }

    hasher.update(b"POLICY\0");
    hasher.update(inputs.untracked_policy.as_str().as_bytes());
    hasher.update(b"\0");

    hasher.update(b"STAGED\0");
    hash_len_prefixed(&mut hasher, inputs.staged_raw);

    let mut files_hashed: usize = 0;
    let mut total_bytes_hashed: usize = 0;
    let mut trunc = TruncationTracker::new(
        inputs.submodules_truncated,
        inputs.tracked_symlinks_truncated,
    );
    for sub_path in inputs.submodule_truncated_paths {
        trunc.record(DigestTruncationReason::Submodules, Some(sub_path));
    }
    let mut external_symlinks: BTreeSet<String> = BTreeSet::new();
    let mut seen_porcelain_paths: BTreeSet<String> = BTreeSet::new();

    for entry in inputs.entries {
        hasher.update(b"ENTRY\0");
        hasher.update(&[entry.x, entry.y]);
        hash_len_prefixed(&mut hasher, &entry.path);
        match &entry.orig_path {
            Some(orig) => hash_len_prefixed(&mut hasher, orig),
            None => hash_len_prefixed(&mut hasher, &[]),
        }

        if entry.is_worktree_deleted() {
            hasher.update(b"DELETED\0");
            continue;
        }

        let rel_path = safe_relative_path(&entry.path)?;
        let display_rel = rel_path.to_string_lossy().into_owned();
        seen_porcelain_paths.insert(display_rel.clone());
        let full_path = inputs.git_toplevel.join(&rel_path);

        if entry.is_untracked() && inputs.untracked_policy == UntrackedPolicy::NamesOnly {
            // Still detect external/unsafe symlinks without hashing file content under NamesOnly.
            if has_escaping_ancestor_symlink(inputs.git_toplevel, &rel_path, &canonical_toplevel) {
                hasher.update(b"SYMLINK_EXTERNAL\0");
                record_external_symlink(&mut external_symlinks, &display_rel);
                continue;
            }
            if let Ok(meta) = fs::symlink_metadata(&full_path)
                && meta.file_type().is_symlink()
                && matches!(
                    resolve_in_workspace_symlink(&full_path, &canonical_toplevel),
                    SymlinkResolution::ExternalOrUnsafe
                )
            {
                record_external_symlink(&mut external_symlinks, &display_rel);
            }
            hasher.update(b"UNTRACKED_NAME_ONLY\0");
            continue;
        }

        if has_escaping_ancestor_symlink(inputs.git_toplevel, &rel_path, &canonical_toplevel) {
            hasher.update(b"SYMLINK_EXTERNAL\0");
            record_external_symlink(&mut external_symlinks, &display_rel);
            continue;
        }

        let lmeta = match fs::symlink_metadata(&full_path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                hasher.update(b"VANISHED\0");
                continue;
            }
            Err(err) => {
                return Err(ArlogError::WorkspaceStateUnavailable {
                    reason: format!("failed to stat workspace entry: {err}"),
                });
            }
        };

        if files_hashed >= inputs.caps.max_files {
            trunc.record(DigestTruncationReason::FileCount, Some(&display_rel));
            hasher.update(b"TRUNC_COUNT\0");
            continue;
        }
        files_hashed = files_hashed.saturating_add(1);

        let ftype = lmeta.file_type();
        if ftype.is_symlink() {
            hash_symlink_entry(
                &full_path,
                &display_rel,
                &canonical_toplevel,
                &mut hasher,
                inputs.caps,
                false,
                &mut total_bytes_hashed,
                &mut trunc,
                &mut external_symlinks,
            )?;
        } else if ftype.is_dir() {
            hasher.update(b"DIR\0");
        } else if ftype.is_file() {
            hash_regular_file(
                &full_path,
                &display_rel,
                &mut hasher,
                inputs.caps,
                false,
                &mut total_bytes_hashed,
                &mut trunc,
            )?;
        } else {
            // FIFO / socket / block or char device: never open (prevents blocking on named pipes).
            hasher.update(b"SPECIAL\0");
        }
    }

    // Tracked clean symlinks (mode 120000) not already hashed via porcelain entries.
    let mut emitted_tracked_header = false;
    for rel_str in inputs.tracked_symlinks {
        if seen_porcelain_paths.contains(rel_str) {
            continue;
        }
        let rel_path = safe_relative_path(rel_str.as_bytes())?;
        let full_path = inputs.git_toplevel.join(&rel_path);
        if !emitted_tracked_header {
            hasher.update(b"TRACKED_SYMLINKS\0");
            emitted_tracked_header = true;
        }
        hash_len_prefixed(&mut hasher, rel_str.as_bytes());
        if has_escaping_ancestor_symlink(inputs.git_toplevel, &rel_path, &canonical_toplevel) {
            hasher.update(b"SYMLINK_EXTERNAL\0");
            record_external_symlink(&mut external_symlinks, rel_str);
            continue;
        }
        let lmeta = match fs::symlink_metadata(&full_path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                hasher.update(b"VANISHED\0");
                continue;
            }
            Err(err) => {
                return Err(ArlogError::WorkspaceStateUnavailable {
                    reason: format!("failed to stat tracked symlink `{rel_str}`: {err}"),
                });
            }
        };
        if files_hashed >= inputs.caps.max_files {
            trunc.record(DigestTruncationReason::FileCount, Some(rel_str));
            hasher.update(b"TRUNC_COUNT\0");
            continue;
        }
        files_hashed = files_hashed.saturating_add(1);
        if lmeta.file_type().is_symlink() {
            hash_symlink_entry(
                &full_path,
                rel_str,
                &canonical_toplevel,
                &mut hasher,
                inputs.caps,
                false,
                &mut total_bytes_hashed,
                &mut trunc,
                &mut external_symlinks,
            )?;
        } else {
            hasher.update(b"NON_SYMLINK\0");
        }
    }

    if !inputs.submodule_lines.is_empty() || inputs.submodules_truncated {
        hasher.update(b"SUBMODULES\0");
        for line in inputs.submodule_lines.iter().take(MAX_GIT_SUBMODULES) {
            hash_len_prefixed(&mut hasher, line.as_bytes());
        }
        if inputs.submodules_truncated {
            hasher.update(b"SUBMODULES_TRUNCATED\0");
        }
    }

    if !inputs.extra_watched_paths.is_empty() {
        let mut sorted: BTreeSet<&str> = BTreeSet::new();
        for p in inputs.extra_watched_paths {
            sorted.insert(p.as_str());
        }
        let extra_caps = DigestCaps {
            max_files: sorted.len(),
            max_file_bytes: MAX_EXTRA_WATCHED_FILE_BYTES,
            max_total_bytes: MAX_EXTRA_WATCHED_TOTAL_BYTES,
        };
        let mut extra_total_bytes: usize = 0;

        hasher.update(b"EXTRA_WATCHED\0");
        for rel_str in sorted {
            let rel_path = safe_relative_path(rel_str.as_bytes())?;
            let full_path = inputs.git_toplevel.join(&rel_path);
            hash_len_prefixed(&mut hasher, rel_str.as_bytes());

            // Reject any intermediate symlinked parent escaping canonical_toplevel BEFORE
            // touching `full_path` (blocks symlinked parent directory containment bypass).
            if has_escaping_ancestor_symlink(inputs.git_toplevel, &rel_path, &canonical_toplevel) {
                hasher.update(b"SYMLINK_EXTERNAL\0");
                record_external_symlink(&mut external_symlinks, rel_str);
                continue;
            }

            let lmeta = match fs::symlink_metadata(&full_path) {
                Ok(meta) => meta,
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    hasher.update(b"EXTRA_ABSENT\0");
                    continue;
                }
                Err(err) => {
                    return Err(ArlogError::WorkspaceStateUnavailable {
                        reason: format!("failed to stat extra watched path `{rel_str}`: {err}"),
                    });
                }
            };

            let ftype = lmeta.file_type();
            if ftype.is_symlink() {
                hash_symlink_entry(
                    &full_path,
                    rel_str,
                    &canonical_toplevel,
                    &mut hasher,
                    extra_caps,
                    true,
                    &mut extra_total_bytes,
                    &mut trunc,
                    &mut external_symlinks,
                )?;
            } else if ftype.is_file() {
                // Final canonicalization check before opening to close any parent-swap race.
                let Ok(canon_file) = fs::canonicalize(&full_path) else {
                    hasher.update(b"SYMLINK_EXTERNAL\0");
                    record_external_symlink(&mut external_symlinks, rel_str);
                    continue;
                };
                if !canon_file.starts_with(&canonical_toplevel) {
                    hasher.update(b"SYMLINK_EXTERNAL\0");
                    record_external_symlink(&mut external_symlinks, rel_str);
                    continue;
                }
                hasher.update(b"EXTRA_FILE\0");
                hash_regular_file(
                    &canon_file,
                    rel_str,
                    &mut hasher,
                    extra_caps,
                    true,
                    &mut extra_total_bytes,
                    &mut trunc,
                )?;
            } else if ftype.is_dir() {
                hasher.update(b"EXTRA_DIR\0");
            } else {
                hasher.update(b"EXTRA_SPECIAL\0");
            }
        }
    }

    Ok(WorkingTreeDigestResult {
        digest: hasher.finalize().to_hex().to_string(),
        truncated: trunc.truncated,
        truncation_reasons: if trunc.truncated {
            trunc.reasons.into_iter().collect()
        } else {
            Vec::new()
        },
        truncated_paths: if trunc.truncated {
            trunc.paths.into_iter().collect()
        } else {
            Vec::new()
        },
        external_symlinks: external_symlinks
            .into_iter()
            .take(MAX_REPORTED_EXTERNAL_SYMLINKS)
            .collect(),
    })
}

fn record_external_symlink(set: &mut BTreeSet<String>, rel: &str) {
    if set.len() < MAX_REPORTED_EXTERNAL_SYMLINKS {
        set.insert(rel.to_owned());
    }
}

/// Checks every ancestor directory component of `rel_path` under `git_toplevel` (strictly
/// excluding the leaf component) to detect any symlink that escapes `canonical_toplevel` or
/// cannot be safely canonicalized inside `canonical_toplevel`.
fn has_escaping_ancestor_symlink(
    git_toplevel: &Path,
    rel_path: &Path,
    canonical_toplevel: &Path,
) -> bool {
    let components: Vec<_> = rel_path.components().collect();
    if components.len() <= 1 {
        return false;
    }
    let mut cur = git_toplevel.to_path_buf();
    for comp in components.iter().take(components.len().saturating_sub(1)) {
        cur.push(comp);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    let Ok(canon) = fs::canonicalize(&cur) else {
                        return true;
                    };
                    if !canon.starts_with(canonical_toplevel) {
                        return true;
                    }
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => return false,
            Err(_) => return true,
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn hash_symlink_entry(
    full_path: &Path,
    display_rel: &str,
    canonical_toplevel: &Path,
    hasher: &mut blake3::Hasher,
    caps: DigestCaps,
    is_extra_watched: bool,
    total_bytes_hashed: &mut usize,
    trunc: &mut TruncationTracker,
    external_symlinks: &mut BTreeSet<String>,
) -> Result<(), ArlogError> {
    let target = fs::read_link(full_path).map_err(|err| ArlogError::WorkspaceStateUnavailable {
        reason: format!("failed to read symlink target: {err}"),
    })?;
    let target_bytes = os_str_to_bytes(target.as_os_str());
    let rem_total = caps.max_total_bytes.saturating_sub(*total_bytes_hashed);
    let allowed = caps.max_file_bytes.min(rem_total);
    let to_hash = if target_bytes.len() > allowed {
        let reason = if is_extra_watched {
            DigestTruncationReason::ExtraWatchedPaths
        } else if rem_total <= caps.max_file_bytes {
            DigestTruncationReason::TotalBytes
        } else {
            DigestTruncationReason::FileSize
        };
        trunc.record(reason, Some(display_rel));
        target_bytes.get(..allowed).unwrap_or(&[])
    } else {
        target_bytes.as_slice()
    };
    *total_bytes_hashed = total_bytes_hashed.saturating_add(to_hash.len());
    hasher.update(b"SYMLINK\0");
    hash_len_prefixed(hasher, to_hash);

    match resolve_in_workspace_symlink(full_path, canonical_toplevel) {
        SymlinkResolution::InWorkspaceFile(resolved_target) => {
            hasher.update(b"SYMLINK_TARGET\0");
            hash_regular_file(
                &resolved_target,
                display_rel,
                hasher,
                caps,
                is_extra_watched,
                total_bytes_hashed,
                trunc,
            )?;
        }
        SymlinkResolution::InWorkspaceNonFile => {
            hasher.update(b"SYMLINK_IN_WS_NON_FILE\0");
        }
        SymlinkResolution::ExternalOrUnsafe => {
            hasher.update(b"SYMLINK_EXTERNAL\0");
            record_external_symlink(external_symlinks, display_rel);
        }
    }
    Ok(())
}

pub(crate) enum SymlinkResolution {
    InWorkspaceFile(PathBuf),
    InWorkspaceNonFile,
    ExternalOrUnsafe,
}

/// Resolves a symlink strictly within `canonical_toplevel` with a hard hop cap of
/// `MAX_SYMLINK_RESOLVE_DEPTH` (`4`). Never opens or reads any file outside `canonical_toplevel`.
/// Fails closed if any intermediate parent cannot be canonicalized inside `canonical_toplevel`.
pub(crate) fn resolve_in_workspace_symlink(
    link_path: &Path,
    canonical_toplevel: &Path,
) -> SymlinkResolution {
    let mut current = link_path.to_path_buf();
    for _ in 0..MAX_SYMLINK_RESOLVE_DEPTH {
        let Ok(raw_target) = fs::read_link(&current) else {
            return SymlinkResolution::ExternalOrUnsafe;
        };
        let next = if raw_target.is_absolute() {
            raw_target
        } else {
            match current.parent() {
                Some(parent) => parent.join(raw_target),
                None => return SymlinkResolution::ExternalOrUnsafe,
            }
        };

        // Fail closed if `next`'s parent cannot be canonicalized strictly inside `canonical_toplevel`.
        let Some(parent) = next.parent() else {
            return SymlinkResolution::ExternalOrUnsafe;
        };
        let Ok(canon_parent) = fs::canonicalize(parent) else {
            return SymlinkResolution::ExternalOrUnsafe;
        };
        if !canon_parent.starts_with(canonical_toplevel) {
            return SymlinkResolution::ExternalOrUnsafe;
        }

        let Ok(meta) = fs::symlink_metadata(&next) else {
            return SymlinkResolution::ExternalOrUnsafe;
        };
        if meta.file_type().is_symlink() {
            current = next;
            continue;
        }

        let Ok(canon_target) = fs::canonicalize(&next) else {
            return SymlinkResolution::ExternalOrUnsafe;
        };
        if !canon_target.starts_with(canonical_toplevel) {
            return SymlinkResolution::ExternalOrUnsafe;
        }
        return if meta.file_type().is_file() {
            SymlinkResolution::InWorkspaceFile(canon_target)
        } else {
            SymlinkResolution::InWorkspaceNonFile
        };
    }

    // Exceeded MAX_SYMLINK_RESOLVE_DEPTH (cyclic or excessively deep symlink chain).
    SymlinkResolution::ExternalOrUnsafe
}

fn hash_regular_file(
    full_path: &Path,
    display_rel: &str,
    hasher: &mut blake3::Hasher,
    caps: DigestCaps,
    is_extra_watched: bool,
    total_bytes_hashed: &mut usize,
    trunc: &mut TruncationTracker,
) -> Result<(), ArlogError> {
    let mut file = match File::open(full_path) {
        Ok(f) => f,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            hasher.update(b"VANISHED\0");
            return Ok(());
        }
        Err(err) => {
            return Err(ArlogError::WorkspaceStateUnavailable {
                reason: format!("failed to open workspace file for hashing: {err}"),
            });
        }
    };
    let meta = file
        .metadata()
        .map_err(|err| ArlogError::WorkspaceStateUnavailable {
            reason: format!("failed to stat opened workspace file: {err}"),
        })?;
    if !meta.is_file() {
        hasher.update(b"SPECIAL\0");
        return Ok(());
    }

    let rem_total = caps.max_total_bytes.saturating_sub(*total_bytes_hashed);
    let max_for_file = caps.max_file_bytes.min(rem_total);

    hasher.update(b"FILE\0");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let is_exec = u8::from(meta.permissions().mode() & 0o111 != 0);
        hasher.update(&[is_exec]);
    }
    #[cfg(not(unix))]
    {
        hasher.update(&[0u8]);
    }
    let mut buf = [0u8; STREAM_CHUNK_BYTES];
    let mut read_for_file: usize = 0;

    loop {
        let remaining = max_for_file.saturating_sub(read_for_file);
        if remaining == 0 {
            // Probe 1 byte to detect whether file has more data past the cap.
            let mut probe = [0u8; 1];
            match file.read(&mut probe) {
                Ok(0) => break,
                Ok(_) => {
                    let reason = if is_extra_watched {
                        DigestTruncationReason::ExtraWatchedPaths
                    } else if rem_total <= caps.max_file_bytes {
                        DigestTruncationReason::TotalBytes
                    } else {
                        DigestTruncationReason::FileSize
                    };
                    trunc.record(reason, Some(display_rel));
                    break;
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => {
                    return Err(ArlogError::WorkspaceStateUnavailable {
                        reason: format!("failed reading workspace file tail probe: {err}"),
                    });
                }
            }
        }

        let to_read = remaining.min(STREAM_CHUNK_BYTES);
        let Some(slice) = buf.get_mut(..to_read) else {
            break;
        };
        match file.read(slice) {
            Ok(0) => break,
            Ok(n) => {
                if let Some(data) = slice.get(..n) {
                    hasher.update(data);
                    read_for_file = read_for_file.saturating_add(n);
                    *total_bytes_hashed = total_bytes_hashed.saturating_add(n);
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => {
                return Err(ArlogError::WorkspaceStateUnavailable {
                    reason: format!("failed reading workspace file: {err}"),
                });
            }
        }
    }

    hasher.update(b"\0END_FILE\0");
    hasher.update(&(read_for_file as u64).to_le_bytes());
    Ok(())
}

fn hash_len_prefixed(hasher: &mut blake3::Hasher, data: &[u8]) {
    hasher.update(&(data.len() as u64).to_le_bytes());
    hasher.update(data);
}

fn safe_relative_path(raw: &[u8]) -> Result<PathBuf, ArlogError> {
    let os_str = bytes_to_os_str(raw)?;
    let path = Path::new(os_str);
    if path.as_os_str().is_empty() {
        return Err(ArlogError::WorkspaceStateUnavailable {
            reason: "empty relative path in git porcelain entry".to_owned(),
        });
    }
    for comp in path.components() {
        if matches!(
            comp,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        ) {
            return Err(ArlogError::WorkspaceStateUnavailable {
                reason: "disallowed traversal or absolute path in git porcelain output".to_owned(),
            });
        }
    }
    Ok(path.to_path_buf())
}

fn bytes_to_os_str(raw: &[u8]) -> Result<&OsStr, ArlogError> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        Ok(OsStr::from_bytes(raw))
    }
    #[cfg(not(unix))]
    {
        std::str::from_utf8(raw).map(OsStr::new).map_err(|_| {
            ArlogError::WorkspaceStateUnavailable {
                reason: "non-UTF-8 git path is unsupported on this platform".to_owned(),
            }
        })
    }
}

fn os_str_to_bytes(os: &OsStr) -> Vec<u8> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        os.as_bytes().to_vec()
    }
    #[cfg(not(unix))]
    {
        os.to_string_lossy().as_bytes().to_vec()
    }
}
