use crate::error::ArlogError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PorcelainEntry {
    pub x: u8,
    pub y: u8,
    pub path: Vec<u8>,
    pub orig_path: Option<Vec<u8>>,
}

impl PorcelainEntry {
    pub(crate) fn is_untracked(&self) -> bool {
        self.x == b'?' && self.y == b'?'
    }

    pub(crate) fn is_staged(&self) -> bool {
        !matches!(self.x, b' ' | b'?' | b'!')
    }

    pub(crate) fn is_worktree_deleted(&self) -> bool {
        self.y == b'D' || (self.x == b'D' && self.y == b' ')
    }
}

/// Parses `git status --porcelain=v1 -z` output strictly into deterministic sorted entries.
/// In `-z` format, every record is NUL-terminated (`XY <path>\0`), and rename/copy records
/// (`X` or `Y` in `{'R', 'C'}`) carry a second NUL-terminated `<orig_path>\0` immediately after.
pub(crate) fn parse_porcelain_v1_z(raw: &[u8]) -> Result<Vec<PorcelainEntry>, ArlogError> {
    if raw.is_empty() {
        return Ok(Vec::new());
    }

    let mut entries = Vec::new();
    let mut cursor = 0usize;

    while cursor < raw.len() {
        let Some(rest) = raw.get(cursor..) else {
            break;
        };
        let Some(rel_nul) = rest.iter().position(|&b| b == 0) else {
            return Err(ArlogError::WorkspaceStateUnavailable {
                reason: "malformed git porcelain -z output: missing trailing NUL terminator"
                    .to_owned(),
            });
        };
        let Some(rec) = rest.get(..rel_nul) else {
            return Err(ArlogError::WorkspaceStateUnavailable {
                reason: "malformed git porcelain -z record slice".to_owned(),
            });
        };
        cursor = cursor.saturating_add(rel_nul).saturating_add(1);

        if rec.len() < 4 {
            return Err(ArlogError::WorkspaceStateUnavailable {
                reason: "malformed git porcelain -z record: shorter than 4 bytes".to_owned(),
            });
        }
        let Some(&x) = rec.first() else {
            return Err(ArlogError::WorkspaceStateUnavailable {
                reason: "malformed git porcelain -z record: missing index status".to_owned(),
            });
        };
        let Some(&y) = rec.get(1) else {
            return Err(ArlogError::WorkspaceStateUnavailable {
                reason: "malformed git porcelain -z record: missing worktree status".to_owned(),
            });
        };
        if rec.get(2) != Some(&b' ') {
            return Err(ArlogError::WorkspaceStateUnavailable {
                reason: "malformed git porcelain -z record: expected space separator".to_owned(),
            });
        }
        let Some(path_bytes) = rec.get(3..) else {
            return Err(ArlogError::WorkspaceStateUnavailable {
                reason: "malformed git porcelain -z record: missing path".to_owned(),
            });
        };
        if path_bytes.is_empty() {
            return Err(ArlogError::WorkspaceStateUnavailable {
                reason: "malformed git porcelain -z record: empty path".to_owned(),
            });
        }

        let orig_path = if matches!(x, b'R' | b'C') || matches!(y, b'R' | b'C') {
            let Some(after) = raw.get(cursor..) else {
                return Err(ArlogError::WorkspaceStateUnavailable {
                    reason: "malformed git porcelain -z rename/copy: missing original path"
                        .to_owned(),
                });
            };
            let Some(orig_nul) = after.iter().position(|&b| b == 0) else {
                return Err(ArlogError::WorkspaceStateUnavailable {
                    reason:
                        "malformed git porcelain -z rename/copy: missing original path NUL terminator"
                            .to_owned(),
                });
            };
            let Some(orig_bytes) = after.get(..orig_nul) else {
                return Err(ArlogError::WorkspaceStateUnavailable {
                    reason: "malformed git porcelain -z rename/copy slice".to_owned(),
                });
            };
            if orig_bytes.is_empty() {
                return Err(ArlogError::WorkspaceStateUnavailable {
                    reason: "malformed git porcelain -z rename/copy: empty original path"
                        .to_owned(),
                });
            }
            cursor = cursor.saturating_add(orig_nul).saturating_add(1);
            Some(orig_bytes.to_vec())
        } else {
            None
        };

        entries.push(PorcelainEntry {
            x,
            y,
            path: path_bytes.to_vec(),
            orig_path,
        });
    }

    entries.sort_by(|a, b| {
        a.path
            .cmp(&b.path)
            .then_with(|| a.orig_path.cmp(&b.orig_path))
            .then_with(|| a.x.cmp(&b.x))
            .then_with(|| a.y.cmp(&b.y))
    });

    Ok(entries)
}

pub(crate) fn has_staged_changes(entries: &[PorcelainEntry]) -> bool {
    entries.iter().any(PorcelainEntry::is_staged)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_modified_untracked_rename_and_special_paths_sorted() {
        let raw = b"?? z file\nname.txt\0R  new name.rs\0old name.rs\0 M a.rs\0";
        let entries = parse_porcelain_v1_z(raw).expect("parse porcelain");
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].path, b"a.rs");
        assert_eq!((entries[0].x, entries[0].y), (b' ', b'M'));
        assert_eq!(entries[1].path, b"new name.rs");
        assert_eq!(
            entries[1].orig_path.as_deref(),
            Some(b"old name.rs".as_slice())
        );
        assert!(entries[1].is_staged());
        assert_eq!(entries[2].path, b"z file\nname.txt");
        assert!(entries[2].is_untracked());
    }

    #[test]
    fn rejects_truncated_rename_and_missing_nul() {
        assert!(parse_porcelain_v1_z(b" M no_nul.rs").is_err());
        assert!(parse_porcelain_v1_z(b"R  only_new.rs\0").is_err());
        assert!(parse_porcelain_v1_z(b"M\0").is_err());
        assert!(parse_porcelain_v1_z(b"MMxbad.rs\0").is_err());
    }
}
