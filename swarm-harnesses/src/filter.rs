use swarm_core::config::primitives::HarnessKind;

/// Severity assigned to a harness diagnostic or error message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorSeverity {
    /// Harmless diagnostic or optional-probe error (e.g., unrecognized_model warning,
    /// `/api/hello` or `/messages/count_tokens` 404). Never fails a run or pollutes `FinalOutput`.
    Benign,
    /// In-progress retry notice (e.g., Codex `Reconnecting... 1/5`, Pi compaction retry).
    /// Logged as a warning and ignored if valid output arrives; surfaced as fatal ONLY if
    /// the run ends with no valid output.
    Transient,
    /// Real error (e.g., `429`, `401`, `403`, `400`, `422`, `5xx`, quota, auth, context overflow).
    /// Always treated as fatal (fail-closed default).
    Fatal,
}

/// Classifies an error/diagnostic string emitted by a specific harness.
///
/// Fatal indicators are always checked first, and multi-line strings are only
/// downgraded to `Benign` when every non-empty line matches a benign rule.
pub fn classify_harness_error(kind: HarnessKind, message: &str) -> ErrorSeverity {
    let trimmed = message.trim();
    if trimmed.is_empty() {
        return ErrorSeverity::Fatal;
    }

    // Check explicit retry/reconnection notices first so transient 502/503/429/ECONNRESET
    // retries don't poison `OutputAccumulator.final_output`. If retries exhaust without
    // valid output, `OutputAccumulator::finish()` still surfaces this message as fatal.
    if is_transient_notice(kind, trimmed) {
        return ErrorSeverity::Transient;
    }

    if is_fatal_error_text(trimmed) {
        return ErrorSeverity::Fatal;
    }

    let lines: Vec<&str> = trimmed
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if !lines.is_empty() && lines.iter().all(|l| is_benign_line(kind, l)) {
        return ErrorSeverity::Benign;
    }

    ErrorSeverity::Fatal
}

/// Strips benign diagnostic lines from captured `stderr` while preserving all real
/// errors and ordinary diagnostics.
pub fn filter_harness_stderr(kind: HarnessKind, raw_stderr: &str) -> String {
    let mut kept = Vec::new();
    for line in raw_stderr.lines() {
        let trimmed = line.trim();
        if !trimmed.is_empty() && !is_fatal_error_text(trimmed) && is_benign_line(kind, trimmed) {
            continue;
        }
        kept.push(line);
    }
    kept.join("\n")
}

fn is_benign_line(kind: HarnessKind, line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    match kind {
        HarnessKind::Claude => {
            is_claude_unrecognized_model_line(&lower) || is_claude_optional_probe_line(&lower)
        }
        HarnessKind::Codex => false,
        HarnessKind::Pi => false,
    }
}

fn is_transient_notice(kind: HarnessKind, trimmed: &str) -> bool {
    let lower = trimmed.to_ascii_lowercase();
    match kind {
        HarnessKind::Codex => {
            lower.starts_with("reconnecting...") || lower.starts_with("waiting for network")
        }
        HarnessKind::Claude => false,
        HarnessKind::Pi => false,
    }
}

fn is_claude_unrecognized_model_line(lower: &str) -> bool {
    lower.contains("[unrecognized_model:") || lower.contains("[claude-code:unrecognized_model]")
}

fn is_claude_optional_probe_line(lower: &str) -> bool {
    let is_probe_path = lower.contains("/api/hello") || lower.contains("/messages/count_tokens");
    let is_absent_status = contains_status_code(lower, "404")
        || contains_status_code(lower, "405")
        || lower.contains("not found")
        || lower.contains("method not allowed");
    is_probe_path && is_absent_status
}

fn is_fatal_error_text(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();

    for code in [
        "400", "401", "403", "422", "429", "500", "502", "503", "504",
    ] {
        if contains_status_code(&lower, code) {
            return true;
        }
    }

    const FATAL_SUBSTRINGS: &[&str] = &[
        "rate limit",
        "rate_limit",
        "too many requests",
        "quota",
        "unauthorized",
        "forbidden",
        "authentication",
        "invalid api key",
        "invalid_api_key",
        "billing",
        "overloaded",
        "context_length",
        "context length",
        "prompt is too long",
        "does not support this model",
        "connection refused",
        "permission denied",
        "enotfound",
        "econnreset",
        "econnrefused",
        "etimedout",
    ];
    FATAL_SUBSTRINGS.iter().any(|needle| lower.contains(needle))
}

/// Checks whether `code` appears in `lower` without adjacent ASCII digits
/// (so `"400"` matches `"HTTP 400"` or `":400,"` but not `"1400"` or `"4000"`).
fn contains_status_code(lower: &str, code: &str) -> bool {
    let bytes = lower.as_bytes();
    let needle = code.as_bytes();
    let mut start = 0;
    while let Some(rel) = lower[start..].find(code) {
        let idx = start + rel;
        let end = idx + needle.len();
        let left_ok = idx == 0 || !bytes[idx - 1].is_ascii_alphanumeric();
        let right_ok = end == bytes.len() || !bytes[end].is_ascii_alphanumeric();
        if left_ok && right_ok {
            return true;
        }
        start = idx + 1;
    }
    false
}
