use std::fs;
use std::io;
use std::path::Path;
use std::time::UNIX_EPOCH;

use crate::adapters::outbound::filestore::{
    BRANCHES_DIR_NAME, MACHINES_FILE_NAME, SESSIONS_DIR_NAME,
};
use crate::core::domain::{
    LocalWorkspaceSnapshot, MAX_SYNC_BRANCHES_PER_SESSION, MAX_SYNC_SESSIONS, MachineRegistry,
    SyncBundlePayload, validate_branch_name, validate_session_id,
};
use crate::error::ArlogError;

const FINGERPRINT_DOMAIN: &[u8] = b"arlog-watch-fp-v1\0";
const MACHINES_FP_DOMAIN: &[u8] = b"arlog-watch-machines-fp-v1\0";
const LOGICAL_DIGEST_DOMAIN: &[u8] = b"arlog-watch-logical-v1\0";
const MAX_BRANCH_SEGMENTS_SCAN: usize = 4_096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkspaceFingerprint {
    pub full_blake3: [u8; 32],
    pub machines_blake3: [u8; 32],
}

/// Computes a deterministic, stat-only BLAKE3 metadata fingerprint over synced `.arlog/` files:
/// - `.arlog/HEAD`
/// - `.arlog/machines.json`
/// - `.arlog/sessions/<sid>/branches/<branch>/{meta.json,state.json,events*.jsonl}`
///
/// Explicitly ignores local-only files (`config.json`, `lock`, `quarantine/`, `session.md`,
/// `.sync-stage-*`) and fails closed on symlinks inside `.arlog/`.
pub fn compute_workspace_fingerprint(arlog_dir: &Path) -> Result<WorkspaceFingerprint, ArlogError> {
    let dir_meta = fs::symlink_metadata(arlog_dir).map_err(|err| {
        if err.kind() == io::ErrorKind::NotFound {
            ArlogError::NotInitialized
        } else {
            ArlogError::Io {
                context: "stat .arlog directory for watch fingerprint",
                source: err,
            }
        }
    })?;
    if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
        return Err(ArlogError::CorruptLedger {
            branch: "main".to_owned(),
            seq: None,
            reason: ".arlog path must be a regular non-symlink directory".to_owned(),
        });
    }

    let mut full = blake3::Hasher::new();
    full.update(FINGERPRINT_DOMAIN);

    // 1. `.arlog/HEAD` (required regular file)
    let head_path = arlog_dir.join("HEAD");
    let head_meta = fs::symlink_metadata(&head_path).map_err(|err| {
        if err.kind() == io::ErrorKind::NotFound {
            ArlogError::NotInitialized
        } else {
            ArlogError::Io {
                context: "stat .arlog/HEAD for watch fingerprint",
                source: err,
            }
        }
    })?;
    if head_meta.file_type().is_symlink() || !head_meta.file_type().is_file() {
        return Err(ArlogError::CorruptLedger {
            branch: "main".to_owned(),
            seq: None,
            reason: ".arlog/HEAD must be a regular non-symlink file".to_owned(),
        });
    }
    hash_file_meta(&mut full, "HEAD", &head_meta);

    // 2. `.arlog/machines.json` (optional regular file; also hashed separately)
    let mut machines_hasher = blake3::Hasher::new();
    machines_hasher.update(MACHINES_FP_DOMAIN);
    let machines_path = arlog_dir.join(MACHINES_FILE_NAME);
    match fs::symlink_metadata(&machines_path) {
        Ok(mmeta) => {
            if mmeta.file_type().is_symlink() || !mmeta.file_type().is_file() {
                return Err(ArlogError::CorruptLedger {
                    branch: "main".to_owned(),
                    seq: None,
                    reason: ".arlog/machines.json must be a regular non-symlink file".to_owned(),
                });
            }
            hash_file_meta(&mut full, MACHINES_FILE_NAME, &mmeta);
            hash_file_meta(&mut machines_hasher, MACHINES_FILE_NAME, &mmeta);
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(source) => {
            return Err(ArlogError::Io {
                context: "stat .arlog/machines.json for watch fingerprint",
                source,
            });
        }
    }

    // 3. `.arlog/sessions/<sid>/branches/<branch>/{meta.json,state.json,events*.jsonl}`
    let sessions_root = arlog_dir.join(SESSIONS_DIR_NAME);
    match fs::symlink_metadata(&sessions_root) {
        Ok(smeta) => {
            if smeta.file_type().is_symlink() || !smeta.file_type().is_dir() {
                return Err(ArlogError::CorruptLedger {
                    branch: "main".to_owned(),
                    seq: None,
                    reason: ".arlog/sessions must be a regular non-symlink directory".to_owned(),
                });
            }
            let mut session_ids: Vec<String> = Vec::new();
            for entry in fs::read_dir(&sessions_root).map_err(|source| ArlogError::Io {
                context: "read .arlog/sessions for watch fingerprint",
                source,
            })? {
                let entry = entry.map_err(|source| ArlogError::Io {
                    context: "read session dir entry for watch fingerprint",
                    source,
                })?;
                let ft = entry.file_type().map_err(|source| ArlogError::Io {
                    context: "stat session dir entry for watch fingerprint",
                    source,
                })?;
                if ft.is_symlink() {
                    return Err(ArlogError::CorruptLedger {
                        branch: "main".to_owned(),
                        seq: None,
                        reason: "symlink detected inside .arlog/sessions/".to_owned(),
                    });
                }
                if !ft.is_dir() {
                    continue;
                }
                let Some(sid) = entry.file_name().to_str().map(str::to_owned) else {
                    continue;
                };
                if validate_session_id(&sid).is_err() {
                    continue;
                }
                if session_ids.len() >= MAX_SYNC_SESSIONS {
                    return Err(ArlogError::SyncBundleInvalid {
                        reason: format!(
                            "local workspace exceeds maximum of {MAX_SYNC_SESSIONS} sessions"
                        ),
                    });
                }
                session_ids.push(sid);
            }
            session_ids.sort();

            for sid in session_ids {
                let session_dir = sessions_root.join(&sid);
                let sid_meta =
                    fs::symlink_metadata(&session_dir).map_err(|source| ArlogError::Io {
                        context: "stat session directory for watch fingerprint",
                        source,
                    })?;
                if sid_meta.file_type().is_symlink() || !sid_meta.file_type().is_dir() {
                    return Err(ArlogError::CorruptLedger {
                        branch: sid,
                        seq: None,
                        reason: "session path must be a regular non-symlink directory".to_owned(),
                    });
                }
                let branches_root = session_dir.join(BRANCHES_DIR_NAME);
                match fs::symlink_metadata(&branches_root) {
                    Ok(bmeta) => {
                        if bmeta.file_type().is_symlink() || !bmeta.file_type().is_dir() {
                            return Err(ArlogError::CorruptLedger {
                                branch: sid,
                                seq: None,
                                reason: "branches path must be a regular non-symlink directory"
                                    .to_owned(),
                            });
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                    Err(source) => {
                        return Err(ArlogError::Io {
                            context: "stat session branches directory for watch fingerprint",
                            source,
                        });
                    }
                }

                let mut branch_names: Vec<String> = Vec::new();
                for entry in fs::read_dir(&branches_root).map_err(|source| ArlogError::Io {
                    context: "read branches directory for watch fingerprint",
                    source,
                })? {
                    let entry = entry.map_err(|source| ArlogError::Io {
                        context: "read branch entry for watch fingerprint",
                        source,
                    })?;
                    let ft = entry.file_type().map_err(|source| ArlogError::Io {
                        context: "stat branch entry for watch fingerprint",
                        source,
                    })?;
                    if ft.is_symlink() {
                        return Err(ArlogError::CorruptLedger {
                            branch: sid.clone(),
                            seq: None,
                            reason: "symlink detected inside branches directory".to_owned(),
                        });
                    }
                    if !ft.is_dir() {
                        continue;
                    }
                    let Some(bname) = entry.file_name().to_str().map(str::to_owned) else {
                        continue;
                    };
                    if validate_branch_name(&bname).is_err() {
                        continue;
                    }
                    if branch_names.len() >= MAX_SYNC_BRANCHES_PER_SESSION {
                        return Err(ArlogError::SyncBundleInvalid {
                            reason: format!(
                                "session `{sid}` exceeds maximum of {MAX_SYNC_BRANCHES_PER_SESSION} branches"
                            ),
                        });
                    }
                    branch_names.push(bname);
                }
                branch_names.sort();

                for bname in branch_names {
                    let bdir = branches_root.join(&bname);
                    let bdir_meta =
                        fs::symlink_metadata(&bdir).map_err(|source| ArlogError::Io {
                            context: "stat branch directory for watch fingerprint",
                            source,
                        })?;
                    if bdir_meta.file_type().is_symlink() || !bdir_meta.file_type().is_dir() {
                        return Err(ArlogError::CorruptLedger {
                            branch: bname,
                            seq: None,
                            reason: "branch path must be a regular non-symlink directory"
                                .to_owned(),
                        });
                    }
                    let mut synced_files: Vec<(String, fs::Metadata)> = Vec::new();
                    for entry in fs::read_dir(&bdir).map_err(|source| ArlogError::Io {
                        context: "read branch files for watch fingerprint",
                        source,
                    })? {
                        let entry = entry.map_err(|source| ArlogError::Io {
                            context: "read branch file entry for watch fingerprint",
                            source,
                        })?;
                        let fname = match entry.file_name().to_str() {
                            Some(s) => s.to_owned(),
                            None => continue,
                        };
                        if !is_synced_branch_file(&fname) {
                            continue;
                        }
                        let meta = fs::symlink_metadata(entry.path()).map_err(|source| {
                            ArlogError::Io {
                                context: "stat branch file for watch fingerprint",
                                source,
                            }
                        })?;
                        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                            return Err(ArlogError::CorruptLedger {
                                branch: bname.clone(),
                                seq: None,
                                reason: format!(
                                    "synced ledger file `{fname}` must be a regular non-symlink file"
                                ),
                            });
                        }
                        if synced_files.len() >= MAX_BRANCH_SEGMENTS_SCAN {
                            return Err(ArlogError::SyncBundleInvalid {
                                reason: format!(
                                    "branch `{bname}` exceeds maximum scanned ledger file count ({MAX_BRANCH_SEGMENTS_SCAN})"
                                ),
                            });
                        }
                        synced_files.push((fname, meta));
                    }
                    synced_files.sort_by(|a, b| a.0.cmp(&b.0));
                    for (fname, meta) in synced_files {
                        let rel = format!("{sid}/{bname}/{fname}");
                        hash_file_meta(&mut full, &rel, &meta);
                    }
                }
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(source) => {
            return Err(ArlogError::Io {
                context: "stat .arlog/sessions for watch fingerprint",
                source,
            });
        }
    }

    Ok(WorkspaceFingerprint {
        full_blake3: *full.finalize().as_bytes(),
        machines_blake3: *machines_hasher.finalize().as_bytes(),
    })
}

fn is_synced_branch_file(name: &str) -> bool {
    if name == "meta.json" || name == "state.json" || name == "events.jsonl" {
        return true;
    }
    if let Some(rest) = name.strip_prefix("events.part")
        && let Some(num) = rest.strip_suffix(".jsonl")
    {
        return !num.is_empty() && num.bytes().all(|b| b.is_ascii_digit());
    }
    false
}

fn hash_file_meta(hasher: &mut blake3::Hasher, rel_path: &str, meta: &fs::Metadata) {
    hasher.update(&(rel_path.len() as u64).to_le_bytes());
    hasher.update(rel_path.as_bytes());
    hasher.update(&meta.len().to_le_bytes());
    let (secs, nanos) = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| (d.as_secs(), d.subsec_nanos()))
        .unwrap_or((0, 0));
    hasher.update(&secs.to_le_bytes());
    hasher.update(&nanos.to_le_bytes());
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        hasher.update(&meta.dev().to_le_bytes());
        hasher.update(&meta.ino().to_le_bytes());
    }
    #[cfg(not(unix))]
    {
        hasher.update(&0u64.to_le_bytes());
        hasher.update(&0u64.to_le_bytes());
    }
}

/// Computes a canonical 32-byte BLAKE3 logical digest of a `LocalWorkspaceSnapshot`
/// (identical to `logical_digest_from_payload` for equivalent state).
pub fn logical_digest_from_local(local: &LocalWorkspaceSnapshot) -> Result<[u8; 32], ArlogError> {
    let mut h = blake3::Hasher::new();
    h.update(LOGICAL_DIGEST_DOMAIN);
    hash_lp(&mut h, local.head.session_id.as_bytes());
    hash_lp(&mut h, local.head.default_branch.as_bytes());
    hash_registry(&mut h, local.machines.as_ref())?;
    h.update(&(local.sessions.len() as u64).to_le_bytes());
    for (sid, branches) in &local.sessions {
        hash_lp(&mut h, sid.as_bytes());
        h.update(&(branches.len() as u64).to_le_bytes());
        for (bname, bstate) in branches {
            hash_lp(&mut h, bname.as_bytes());
            hash_lp(&mut h, bstate.meta.anchor_hash.as_bytes());
            h.update(&(bstate.events.len() as u64).to_le_bytes());
            let tip_hash = bstate
                .events
                .last()
                .map(|e| e.hash.as_str())
                .unwrap_or(bstate.meta.anchor_hash.as_str());
            hash_lp(&mut h, tip_hash.as_bytes());
        }
    }
    Ok(*h.finalize().as_bytes())
}

/// Computes the exact same canonical 32-byte BLAKE3 logical digest from an exported `SyncBundlePayload`.
pub fn logical_digest_from_payload(payload: &SyncBundlePayload) -> Result<[u8; 32], ArlogError> {
    let mut h = blake3::Hasher::new();
    h.update(LOGICAL_DIGEST_DOMAIN);
    hash_lp(&mut h, payload.head.session_id.as_bytes());
    hash_lp(&mut h, payload.head.default_branch.as_bytes());
    hash_registry(&mut h, Some(&payload.machines))?;
    h.update(&(payload.sessions.len() as u64).to_le_bytes());
    for (sid, session) in &payload.sessions {
        hash_lp(&mut h, sid.as_bytes());
        h.update(&(session.branches.len() as u64).to_le_bytes());
        for (bname, bsnap) in &session.branches {
            hash_lp(&mut h, bname.as_bytes());
            hash_lp(&mut h, bsnap.meta.anchor_hash.as_bytes());
            h.update(&(bsnap.events.len() as u64).to_le_bytes());
            let tip_hash = bsnap
                .events
                .last()
                .map(|e| e.hash.as_str())
                .unwrap_or(bsnap.meta.anchor_hash.as_str());
            hash_lp(&mut h, tip_hash.as_bytes());
        }
    }
    Ok(*h.finalize().as_bytes())
}

fn hash_registry(
    hasher: &mut blake3::Hasher,
    registry: Option<&MachineRegistry>,
) -> Result<(), ArlogError> {
    match registry {
        Some(reg) => {
            let bytes = serde_json::to_vec(reg).map_err(|source| ArlogError::Serialization {
                context: "serialize machine registry for watch logical digest",
                source,
            })?;
            hash_lp(hasher, &bytes);
        }
        None => hash_lp(hasher, b""),
    }
    Ok(())
}

fn hash_lp(hasher: &mut blake3::Hasher, bytes: &[u8]) {
    hasher.update(&(bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}
