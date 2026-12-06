use std::sync::LazyLock;

use regex::{NoExpand, Regex};
use zeroize::Zeroizing;

use crate::core::ports::Redactor;

use super::{CAPTURE_OVERLAP_BYTES, MAX_PROOF_DRAIN_BYTES};

const REDACT_MARKER_PREFIX: &str = "[REDACTED:";

/// Catches an orphaned PEM private-key body + footer whose `-----BEGIN` header
/// was truncated off the front of a wrapped rolling tail buffer.
static ORPHANED_PEM_FOOTER: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"(?m)(?:\A[A-Za-z0-9+/=]{1,}\r?\n)?(?:^(?:[A-Za-z0-9+/=]{4,}|Proc-Type:[^\r\n]*|DEK-Info:[^\r\n]*|[ \t]*)\r?\n)*-----END [A-Z0-9 ]*PRIVATE KEY-----",
    )
    .ok()
});

pub(crate) struct BoundedCapture {
    max_output_bytes: usize,
    head_raw_cap: usize,
    tail_raw_cap: usize,
    head: Zeroizing<Vec<u8>>,
    tail_ring: Zeroizing<Vec<u8>>,
    tail_pos: usize,
    tail_wrapped: bool,
    total_bytes: u64,
    hasher: blake3::Hasher,
    flood_exceeded: bool,
}

impl BoundedCapture {
    pub(crate) fn new(max_output_bytes: usize) -> Self {
        let head_budget_est = max_output_bytes / 4;
        let tail_budget_est = max_output_bytes.saturating_sub(head_budget_est);
        let head_raw_cap =
            max_output_bytes.max(head_budget_est.saturating_add(CAPTURE_OVERLAP_BYTES));
        let tail_raw_cap = tail_budget_est.saturating_add(CAPTURE_OVERLAP_BYTES);

        Self {
            max_output_bytes,
            head_raw_cap,
            tail_raw_cap,
            head: Zeroizing::new(Vec::new()),
            tail_ring: Zeroizing::new(Vec::new()),
            tail_pos: 0,
            tail_wrapped: false,
            total_bytes: 0,
            hasher: blake3::Hasher::new(),
            flood_exceeded: false,
        }
    }

    pub(crate) fn push_chunk(&mut self, chunk: &[u8]) -> bool {
        if chunk.is_empty() {
            return true;
        }
        let next_total = self.total_bytes.saturating_add(chunk.len() as u64);
        if next_total > MAX_PROOF_DRAIN_BYTES {
            self.flood_exceeded = true;
            return false;
        }
        self.total_bytes = next_total;
        self.hasher.update(chunk);

        let head_rem = self.head_raw_cap.saturating_sub(self.head.len());
        if head_rem > 0 {
            let take = head_rem.min(chunk.len());
            if let Some(slice) = chunk.get(..take) {
                self.head.extend_from_slice(slice);
            }
        }

        self.push_tail(chunk);
        true
    }

    pub(crate) fn flood_exceeded(&self) -> bool {
        self.flood_exceeded
    }

    fn push_tail(&mut self, chunk: &[u8]) {
        if self.tail_raw_cap == 0 {
            return;
        }
        if chunk.len() >= self.tail_raw_cap {
            let start = chunk.len().saturating_sub(self.tail_raw_cap);
            self.tail_ring.clear();
            if let Some(slice) = chunk.get(start..) {
                self.tail_ring.extend_from_slice(slice);
            }
            self.tail_pos = 0;
            self.tail_wrapped = true;
            return;
        }

        if !self.tail_wrapped {
            let free = self.tail_raw_cap.saturating_sub(self.tail_ring.len());
            if chunk.len() <= free {
                self.tail_ring.extend_from_slice(chunk);
                return;
            }
            if let Some(first) = chunk.get(..free) {
                self.tail_ring.extend_from_slice(first);
            }
            let overflow = chunk.len().saturating_sub(free);
            if let (Some(src), Some(dst)) = (chunk.get(free..), self.tail_ring.get_mut(..overflow))
            {
                dst.copy_from_slice(src);
            }
            self.tail_pos = overflow;
            self.tail_wrapped = true;
            return;
        }

        let first_len = self
            .tail_raw_cap
            .saturating_sub(self.tail_pos)
            .min(chunk.len());
        if let (Some(src), Some(dst)) = (
            chunk.get(..first_len),
            self.tail_ring
                .get_mut(self.tail_pos..self.tail_pos.saturating_add(first_len)),
        ) {
            dst.copy_from_slice(src);
        }
        let rest_len = chunk.len().saturating_sub(first_len);
        if rest_len > 0
            && let (Some(src), Some(dst)) =
                (chunk.get(first_len..), self.tail_ring.get_mut(..rest_len))
        {
            dst.copy_from_slice(src);
        }
        self.tail_pos = (self.tail_pos.saturating_add(chunk.len())) % self.tail_raw_cap;
    }

    fn linearize_tail(&self) -> Zeroizing<Vec<u8>> {
        if !self.tail_wrapped {
            return Zeroizing::new(self.tail_ring.as_slice().to_vec());
        }
        let mut out = Zeroizing::new(Vec::with_capacity(self.tail_ring.len()));
        if let Some(older) = self.tail_ring.get(self.tail_pos..) {
            out.extend_from_slice(older);
        }
        if let Some(newer) = self.tail_ring.get(..self.tail_pos) {
            out.extend_from_slice(newer);
        }
        out
    }

    pub(crate) fn finalize<R: Redactor>(
        self,
        redactor: &R,
        effective_max_output_bytes: usize,
    ) -> (String, bool, u64, Option<String>) {
        let cap = effective_max_output_bytes.min(self.max_output_bytes);
        if cap == 0 {
            if self.total_bytes == 0 {
                return (String::new(), false, 0, None);
            }
            let digest = self.hasher.finalize().to_hex().as_str().to_owned();
            return (String::new(), true, self.total_bytes, Some(digest));
        }

        if self.total_bytes <= self.head_raw_cap as u64 {
            // `self.head` holds 100% of raw stream bytes without dropping the middle.
            let raw_all = Zeroizing::new(String::from_utf8_lossy(&self.head).into_owned());
            let redacted = redactor.sanitize_text(raw_all);
            if redacted.len() <= cap {
                return (redacted, false, self.total_bytes, None);
            }
            let assembled = assemble_truncated(&redacted, &redacted, redacted.len() as u64, cap);
            let digest = self.hasher.finalize().to_hex().as_str().to_owned();
            return (assembled, true, self.total_bytes, Some(digest));
        }

        // True overflow: limit head slice to `head_budget + overlap` so head cannot
        // bleed into bytes already owned by `tail_ring` if head redaction shrinks heavily.
        let head_slice_cap = (cap / 4).saturating_add(CAPTURE_OVERLAP_BYTES);
        let head_slice = self
            .head
            .get(..head_slice_cap.min(self.head.len()))
            .unwrap_or(&self.head);
        let raw_head = Zeroizing::new(String::from_utf8_lossy(head_slice).into_owned());
        let redacted_head = redactor.sanitize_text(raw_head);

        let tail_bytes = self.linearize_tail();
        let trimmed_tail_bytes = skip_leading_utf8_continuations(&tail_bytes, self.tail_wrapped);
        let raw_tail = Zeroizing::new(String::from_utf8_lossy(trimmed_tail_bytes).into_owned());
        let redacted_tail = redactor.sanitize_text(raw_tail);
        let redacted_tail = if self.tail_wrapped {
            redact_orphaned_pem_footer(redacted_tail)
        } else {
            redacted_tail
        };

        let assembled = assemble_truncated(&redacted_head, &redacted_tail, self.total_bytes, cap);
        let digest = self.hasher.finalize().to_hex().as_str().to_owned();
        (assembled, true, self.total_bytes, Some(digest))
    }
}

fn redact_orphaned_pem_footer(text: String) -> String {
    let Some(re) = ORPHANED_PEM_FOOTER.as_ref() else {
        return text;
    };
    if !text.contains("PRIVATE KEY-----") {
        return text;
    }
    match re.replace_all(&text, NoExpand("[REDACTED:PRIVATE_KEY]")) {
        std::borrow::Cow::Borrowed(_) => text,
        std::borrow::Cow::Owned(s) => s,
    }
}

fn skip_leading_utf8_continuations(bytes: &[u8], wrapped: bool) -> &[u8] {
    if !wrapped {
        return bytes;
    }
    let mut skip = 0usize;
    while skip < 3 {
        match bytes.get(skip) {
            Some(&b) if (b & 0xC0) == 0x80 => skip += 1,
            _ => break,
        }
    }
    bytes.get(skip..).unwrap_or(bytes)
}

fn assemble_truncated(
    redacted_head: &str,
    redacted_tail: &str,
    total_bytes: u64,
    max_output_bytes: usize,
) -> String {
    let prelim_omitted = total_bytes.saturating_sub(max_output_bytes as u64).max(1);
    let prelim_marker = format!("\n... [TRUNCATED {prelim_omitted} bytes] ...\n");
    let content_budget_est = max_output_bytes.saturating_sub(prelim_marker.len());
    let omitted = total_bytes.saturating_sub(content_budget_est as u64).max(1);
    let marker = format!("\n... [TRUNCATED {omitted} bytes] ...\n");

    let content_budget = max_output_bytes.saturating_sub(marker.len());
    let head_budget = content_budget / 4;
    let tail_budget = content_budget.saturating_sub(head_budget);

    let head_part = trim_head_safe(redacted_head, head_budget);
    let tail_part = trim_tail_safe(redacted_tail, tail_budget);

    let mut out = String::with_capacity(
        head_part
            .len()
            .saturating_add(marker.len())
            .saturating_add(tail_part.len()),
    );
    out.push_str(head_part);
    out.push_str(&marker);
    out.push_str(tail_part);
    out
}

fn floor_char_boundary(s: &str, max_bytes: usize) -> usize {
    let mut idx = max_bytes.min(s.len());
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

fn ceil_char_boundary(s: &str, min_bytes: usize) -> usize {
    let mut idx = min_bytes.min(s.len());
    while idx < s.len() && !s.is_char_boundary(idx) {
        idx += 1;
    }
    idx
}

pub(crate) fn trim_head_safe(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut cut = floor_char_boundary(s, max_bytes);
    if let Some(bracket_pos) = s.get(..cut).and_then(|prefix| prefix.rfind('['))
        && let Some(from_bracket) = s.get(bracket_pos..)
        && from_bracket.starts_with(REDACT_MARKER_PREFIX)
        && let Some(before_cut) = s.get(bracket_pos..cut)
        && !before_cut.contains(']')
        && let Some(after_cut) = s.get(cut..)
        && after_cut.contains(']')
    {
        cut = bracket_pos;
    }
    s.get(..cut).unwrap_or("")
}

pub(crate) fn trim_tail_safe(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut start = ceil_char_boundary(s, s.len().saturating_sub(max_bytes));
    if let Some(bracket_pos) = s.get(..start).and_then(|prefix| prefix.rfind('['))
        && let Some(from_bracket) = s.get(bracket_pos..)
        && from_bracket.starts_with(REDACT_MARKER_PREFIX)
        && let Some(before_start) = s.get(bracket_pos..start)
        && !before_start.contains(']')
        && let Some(rel_end) = s.get(start..).and_then(|after| after.find(']'))
    {
        start = start.saturating_add(rel_end).saturating_add(1);
    }
    s.get(start..).unwrap_or("")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapters::outbound::RegexRedactor;

    #[test]
    fn trim_safe_never_slices_redaction_markers_or_utf8() {
        let s = "hello [REDACTED:GITHUB_TOKEN] world";
        // Cut inside "[RED" -> backs up before '['
        assert_eq!(trim_head_safe(s, 10), "hello ");
        // Cut inside "[REDACTED:GITH" -> backs up before '['
        assert_eq!(trim_head_safe(s, 20), "hello ");
        // Cut right after ']' -> keeps full marker
        assert_eq!(trim_head_safe(s, 29), "hello [REDACTED:GITHUB_TOKEN]");

        // Tail cut inside marker -> advances past ']'
        assert_eq!(trim_tail_safe(s, 15), " world");
        assert_eq!(trim_tail_safe(s, 27), " world");
        // Tail cut right at '[' -> keeps full marker
        assert_eq!(trim_tail_safe(s, 29), "[REDACTED:GITHUB_TOKEN] world");

        // Multi-byte UTF-8 boundary safety
        let emoji = "a🦀🦀b";
        assert_eq!(trim_head_safe(emoji, 3), "a");
        assert_eq!(trim_tail_safe(emoji, 3), "b");
    }

    #[test]
    fn cut_boundary_secret_and_expansion_overflow_stay_within_cap() {
        let redactor = RegexRedactor::new(&[]).expect("builtin redactor");

        // Case 1: Secret straddling the 4 KB head budget in a 32 KB output
        let mut cap = BoundedCapture::new(16_384);
        let token = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        let mut payload = vec![b'H'; 4_070];
        payload.push(b' ');
        payload.extend_from_slice(token.as_bytes());
        payload.push(b' ');
        payload.extend_from_slice(&vec![b'M'; 16_000]);
        // Also place a secret right across the tail boundary
        payload.push(b' ');
        payload.extend_from_slice(token.as_bytes());
        payload.push(b' ');
        payload.extend_from_slice(&vec![b'T'; 12_250]);

        for chunk in payload.chunks(1_024) {
            assert!(cap.push_chunk(chunk));
        }
        let (snippet, truncated, total_bytes, digest) = cap.finalize(&redactor, 16_384);
        assert!(truncated);
        assert_eq!(total_bytes, payload.len() as u64);
        assert_eq!(
            digest.as_deref(),
            Some(blake3::hash(&payload).to_hex().as_str())
        );
        assert!(snippet.len() <= 16_384);
        assert!(!snippet.contains(token));
        assert!(!snippet.contains("ghp_"));
        assert!(snippet.contains("[TRUNCATED "));

        // Case 2: Raw output <= 256 bytes expanding past 256 bytes after redaction
        let mut cap_expand = BoundedCapture::new(256);
        let mut short_secrets = String::new();
        for _ in 0..10 {
            short_secrets.push_str("https://u:p@h.io "); // 17 B -> expands to ~38 B redacted
        }
        assert!(short_secrets.len() <= 256);
        assert!(cap_expand.push_chunk(short_secrets.as_bytes()));
        let (snippet2, truncated2, _, _) = cap_expand.finalize(&redactor, 256);
        assert!(truncated2);
        assert!(snippet2.len() <= 256);
        assert!(!snippet2.contains("u:p@"));
        assert!(snippet2.contains("[TRUNCATED "));
    }

    #[test]
    fn tail_ring_wrap_skips_split_utf8_continuation_bytes() {
        let redactor = RegexRedactor::new(&[]).expect("builtin redactor");
        let mut cap = BoundedCapture::new(256);
        let mut data = vec![b'A'; 500];
        for _ in 0..400 {
            data.extend_from_slice("🦀".as_bytes());
        }
        for chunk in data.chunks(137) {
            assert!(cap.push_chunk(chunk));
        }
        let (snippet, truncated, _, _) = cap.finalize(&redactor, 256);
        assert!(truncated);
        assert!(snippet.len() <= 256);
        assert!(snippet.ends_with('🦀'));
    }

    #[test]
    fn rt_high3_orphaned_pem_footer_in_wrapped_tail_redacted() {
        assert!(ORPHANED_PEM_FOOTER.is_some());
        let redactor = RegexRedactor::new(&[]).expect("builtin redactor");
        let mut cap = BoundedCapture::new(16_384);

        // Build a 32 KB stream where a ~2 KB PEM key starts before `tail_ring`
        // (`total - 12_800`) so `-----BEGIN` is dropped and body + `-----END`
        // land inside the wrapped `tail_ring`.
        let mut pem = String::from("-----BEGIN RSA PRIVATE KEY-----\n");
        for i in 0..32 {
            pem.push_str(&format!(
                "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC{:04}ABCD+\n",
                i
            ));
        }
        pem.push_str("-----END RSA PRIVATE KEY-----\n");

        let mut payload = Vec::new();
        payload.extend_from_slice(&vec![b'H'; 18_500]);
        payload.extend_from_slice(pem.as_bytes());
        payload.extend_from_slice(b"AFTER_PEM_DIAGNOSTIC\n");
        payload.extend_from_slice(&vec![b'T'; 11_500]);

        for chunk in payload.chunks(1_024) {
            assert!(cap.push_chunk(chunk));
        }
        let (snippet, truncated, _, _) = cap.finalize(&redactor, 16_384);
        assert!(truncated);
        assert!(snippet.len() <= 16_384);
        assert!(snippet.contains("[REDACTED:PRIVATE_KEY]"));
        assert!(snippet.contains("AFTER_PEM_DIAGNOSTIC"));
        assert!(!snippet.contains("MIIEvQIBADAN"));
        assert!(!snippet.contains("END RSA PRIVATE KEY"));
    }

    #[test]
    fn rt_med1_redaction_shrink_no_duplication() {
        let redactor = RegexRedactor::new(&[]).expect("builtin redactor");

        // Case A: 300 B raw (> 256 B cap, <= head_raw_cap) shrinks to ~50 B after redaction -> not truncated, no duplicate
        let mut cap_small = BoundedCapture::new(256);
        let long_bearer = format!("PRE Bearer {} POST", "A".repeat(280));
        assert!(long_bearer.len() > 256);
        assert!(cap_small.push_chunk(long_bearer.as_bytes()));
        let (snippet, truncated, _, _) = cap_small.finalize(&redactor, 256);
        assert!(!truncated, "shrunk output fits within cap: {snippet}");
        assert_eq!(snippet, "PRE Bearer [REDACTED:BEARER_TOKEN] POST");

        // Case B: 17,000 B raw (> 16,384 B cap) with a 3 KB PEM key at byte 0 -> head & tail remain disjoint
        let mut cap_large = BoundedCapture::new(16_384);
        let mut pem = String::from("-----BEGIN RSA PRIVATE KEY-----\n");
        for _ in 0..50 {
            pem.push_str("MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC1234567890+\n");
        }
        pem.push_str("-----END RSA PRIVATE KEY-----\n");
        let mut stream = Vec::new();
        stream.extend_from_slice(pem.as_bytes());
        stream.extend_from_slice(&vec![b'X'; 3_000]);
        stream.extend_from_slice(b"UNIQUE_MID_MARKER_999");
        stream.extend_from_slice(&vec![b'Y'; 11_000]);
        assert!(stream.len() > 16_384);

        for chunk in stream.chunks(1_024) {
            assert!(cap_large.push_chunk(chunk));
        }
        let (snippet_large, truncated_large, _, _) = cap_large.finalize(&redactor, 16_384);
        assert!(truncated_large);
        assert!(snippet_large.len() <= 16_384);
        assert_eq!(
            snippet_large.matches("UNIQUE_MID_MARKER_999").count(),
            1,
            "marker must not be duplicated across head and tail"
        );
    }
}
