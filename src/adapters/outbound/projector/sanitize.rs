pub const TRUNCATION_SUFFIX: &str = "... [truncated]";

#[inline]
fn is_bidi_or_bom(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}'
            | '\u{200E}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
    )
}

#[inline]
fn is_line_break_or_tab(ch: char) -> bool {
    matches!(
        ch,
        '\n' | '\r' | '\t' | '\u{0085}' | '\u{2028}' | '\u{2029}'
    )
}

/// Consumes CSI parameter (`0x30..=0x3F`), intermediate (`0x20..=0x2F`), and final (`0x40..=0x7E`) bytes.
/// Leaves `idx` on a valid UTF-8 boundary because every consumed byte is ASCII (`< 0x80`).
fn consume_csi_body(bytes: &[u8], mut idx: usize) -> usize {
    while let Some(&b) = bytes.get(idx) {
        if (0x30..=0x3F).contains(&b) {
            idx = idx.saturating_add(1);
        } else {
            break;
        }
    }
    while let Some(&b) = bytes.get(idx) {
        if (0x20..=0x2F).contains(&b) {
            idx = idx.saturating_add(1);
        } else {
            break;
        }
    }
    if let Some(&b) = bytes.get(idx)
        && (0x40..=0x7E).contains(&b)
    {
        idx = idx.saturating_add(1);
    }
    idx
}

/// Consumes a string-terminated ANSI/VT sequence body (OSC, DCS, SOS, PM, APC)
/// until BEL (`0x07`, when `allow_bel`), 7-bit ST (`ESC \`), 8-bit UTF-8 ST (`U+009C` = `0xC2 0x9C`),
/// or EOF. Every stopping point lies on a valid UTF-8 character boundary.
fn consume_string_sequence(bytes: &[u8], mut idx: usize, allow_bel: bool) -> usize {
    while let Some(&b) = bytes.get(idx) {
        if allow_bel && b == 0x07 {
            return idx.saturating_add(1);
        }
        if b == 0x1B && bytes.get(idx.saturating_add(1)) == Some(&b'\\') {
            return idx.saturating_add(2);
        }
        if b == 0xC2 && bytes.get(idx.saturating_add(1)) == Some(&0x9C) {
            return idx.saturating_add(2);
        }
        idx = idx.saturating_add(1);
    }
    idx
}

/// Consumes an ESC-introduced sequence starting at `esc_idx` (where `bytes[esc_idx] == 0x1B`).
/// Returns the next valid UTF-8 byte index after the stripped sequence.
fn consume_escape_sequence(bytes: &[u8], esc_idx: usize) -> usize {
    let next_idx = esc_idx.saturating_add(1);
    let Some(&intro) = bytes.get(next_idx) else {
        return next_idx;
    };

    match intro {
        // CSI: ESC [
        b'[' => consume_csi_body(bytes, next_idx.saturating_add(1)),
        // OSC: ESC ] ... (BEL | 7-bit ST | 8-bit ST | EOF)
        b']' => consume_string_sequence(bytes, next_idx.saturating_add(1), true),
        // DCS (P), SOS (X), PM (^), APC (_): terminated by 7-bit ST, 8-bit ST, or EOF
        b'P' | b'X' | b'^' | b'_' => {
            consume_string_sequence(bytes, next_idx.saturating_add(1), false)
        }
        // nF escape sequences: intermediate bytes 0x20..=0x2F followed by final 0x30..=0x7E
        0x20..=0x2F => {
            let mut idx = next_idx.saturating_add(1);
            while let Some(&b) = bytes.get(idx) {
                if (0x20..=0x2F).contains(&b) {
                    idx = idx.saturating_add(1);
                } else {
                    break;
                }
            }
            if let Some(&b) = bytes.get(idx)
                && (0x30..=0x7E).contains(&b)
            {
                idx = idx.saturating_add(1);
            }
            idx
        }
        // Standard 2-byte escape sequence
        0x30..=0x7E => next_idx.saturating_add(1),
        // Malformed / bare ESC followed by control or non-ASCII byte: drop only ESC
        _ => next_idx,
    }
}

/// Truncates `s` to `<= max_bytes` on a valid UTF-8 character boundary,
/// appending `TRUNCATION_SUFFIX` when truncated and space allows.
pub(crate) fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    if max_bytes < TRUNCATION_SUFFIX.len() {
        let mut end = max_bytes.min(s.len());
        while end > 0 && !s.is_char_boundary(end) {
            end -= 1;
        }
        return s.get(..end).unwrap_or("").to_owned();
    }
    let prefix_budget = max_bytes.saturating_sub(TRUNCATION_SUFFIX.len());
    let mut end = prefix_budget.min(s.len());
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    let prefix = s.get(..end).unwrap_or("");
    let mut out = String::with_capacity(prefix.len().saturating_add(TRUNCATION_SUFFIX.len()));
    out.push_str(prefix);
    out.push_str(TRUNCATION_SUFFIX);
    out
}

/// Single-pass `O(n)` sanitizer for single-line display fields.
/// Strips ANSI/VT escapes, BiDi controls, and control characters; collapses
/// line breaks and tabs into a single ASCII space (ignoring leading/trailing breaks);
/// truncates on a UTF-8 boundary to `<= max_bytes`.
pub(crate) fn sanitize_single_line(input: &str, max_bytes: usize) -> String {
    if max_bytes == 0 || input.is_empty() {
        return String::new();
    }

    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len().min(max_bytes.saturating_add(4)));
    let mut idx = 0usize;
    let mut pending_break_space = false;

    while let Some(&b) = bytes.get(idx) {
        if b == 0x1B {
            idx = consume_escape_sequence(bytes, idx);
            continue;
        }

        let Some(rest) = input.get(idx..) else {
            break;
        };
        let Some(ch) = rest.chars().next() else {
            break;
        };
        idx = idx.saturating_add(ch.len_utf8());

        // 8-bit C1 sequence introducers: CSI (0x9B), OSC (0x9D), DCS/SOS/PM/APC (0x90/0x98/0x9E/0x9F)
        match ch {
            '\u{009B}' => {
                idx = consume_csi_body(bytes, idx);
                continue;
            }
            '\u{009D}' => {
                idx = consume_string_sequence(bytes, idx, true);
                continue;
            }
            '\u{0090}' | '\u{0098}' | '\u{009E}' | '\u{009F}' => {
                idx = consume_string_sequence(bytes, idx, false);
                continue;
            }
            _ => {}
        }

        if is_bidi_or_bom(ch) {
            continue;
        }

        if is_line_break_or_tab(ch) {
            if !out.is_empty() {
                pending_break_space = true;
            }
            continue;
        }

        if ch.is_control() {
            continue;
        }

        if pending_break_space {
            if !out.ends_with(' ') {
                out.push(' ');
            }
            pending_break_space = false;
        }
        out.push(ch);

        if out.len() > max_bytes {
            return truncate_utf8(&out, max_bytes);
        }
    }

    out
}

/// Single-pass `O(n)` sanitizer for multi-line code/output blocks (Markdown).
/// Strips ANSI/VT escapes, BiDi controls, bare `\r`, and other control characters,
/// normalizing `\r\n` -> `\n` while preserving `\n` and `\t`.
pub(crate) fn sanitize_multiline(input: &str, max_bytes: usize) -> String {
    if max_bytes == 0 || input.is_empty() {
        return String::new();
    }

    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len().min(max_bytes.saturating_add(4)));
    let mut idx = 0usize;

    while let Some(&b) = bytes.get(idx) {
        if b == 0x1B {
            idx = consume_escape_sequence(bytes, idx);
            continue;
        }

        let Some(rest) = input.get(idx..) else {
            break;
        };
        let Some(ch) = rest.chars().next() else {
            break;
        };
        idx = idx.saturating_add(ch.len_utf8());

        match ch {
            '\u{009B}' => {
                idx = consume_csi_body(bytes, idx);
                continue;
            }
            '\u{009D}' => {
                idx = consume_string_sequence(bytes, idx, true);
                continue;
            }
            '\u{0090}' | '\u{0098}' | '\u{009E}' | '\u{009F}' => {
                idx = consume_string_sequence(bytes, idx, false);
                continue;
            }
            _ => {}
        }

        if is_bidi_or_bom(ch) {
            continue;
        }

        if ch == '\r' {
            // Normalize CRLF -> LF (LF will be processed on next iteration); drop bare CR.
            continue;
        }

        if ch == '\n' || ch == '\t' {
            out.push(ch);
        } else if ch.is_control() {
            continue;
        } else {
            out.push(ch);
        }

        if out.len() > max_bytes {
            return truncate_utf8(&out, max_bytes);
        }
    }

    out
}

/// Returns a backtick fence strictly longer than any contiguous backtick run in `content`
/// (minimum 3 backticks).
pub(crate) fn markdown_fence(content: &str) -> String {
    let mut max_run = 0usize;
    let mut cur_run = 0usize;
    for b in content.bytes() {
        if b == b'`' {
            cur_run = cur_run.saturating_add(1);
            if cur_run > max_run {
                max_run = cur_run;
            }
        } else {
            cur_run = 0;
        }
    }
    "`".repeat(max_run.max(2).saturating_add(1))
}

/// Wraps `content` in a CommonMark-safe inline code span that cannot be broken by backticks.
pub(crate) fn markdown_inline_code(content: &str) -> String {
    let mut max_run = 0usize;
    let mut cur_run = 0usize;
    for b in content.bytes() {
        if b == b'`' {
            cur_run = cur_run.saturating_add(1);
            if cur_run > max_run {
                max_run = cur_run;
            }
        } else {
            cur_run = 0;
        }
    }
    let delim_len = max_run.saturating_add(1);
    let delim = "`".repeat(delim_len);
    let needs_pad = content.starts_with('`')
        || content.ends_with('`')
        || (content.starts_with(' ') && content.ends_with(' ') && !content.trim().is_empty());

    let mut out = String::with_capacity(
        content
            .len()
            .saturating_add(delim_len.saturating_mul(2))
            .saturating_add(2),
    );
    out.push_str(&delim);
    if needs_pad {
        out.push(' ');
    }
    out.push_str(content);
    if needs_pad {
        out.push(' ');
    }
    out.push_str(&delim);
    out
}

/// Emits a strictly valid YAML 1.2 / JSON-compatible double-quoted scalar.
pub(crate) fn yaml_quote(s: &str) -> String {
    use std::fmt::Write as _;

    let mut out = String::with_capacity(s.len().saturating_add(2));
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}
