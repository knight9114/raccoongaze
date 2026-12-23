use std::{
    collections::VecDeque,
    ffi::OsStr,
    future::Future,
    path::{Path, PathBuf},
    pin::Pin,
    sync::{Arc, Mutex as StdMutex},
    time::{Duration, Instant},
};

use serde_json::Value;
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    sync::{mpsc, oneshot},
    task::JoinHandle,
};

use swarm_core::{
    config::{
        effective::{PlannerCapabilities, ResolvedHarness, ResolvedSandbox, ResolvedUpstream},
        host::HostSecrets,
        primitives::{AgentRole, FsAccessMode, ModelId, ToolCategory},
    },
    protocol::TokenUsage,
};
use swarm_harnesses::{
    ErrorSeverity, FinalHarnessResult, HarnessEvent, HarnessRunRequest, NormalizedToolCall,
    OutputAccumulator, ToolClassification, adapter_for, classify_tool_name, filter_harness_stderr,
    summarize_tool_input,
};
use swarm_sandbox::{
    AuditHookDecision, AuditHookHandler, AuditHookRequest, SANDBOX_HOME_PATH, SandboxError,
    runner::{HarnessPlan, SpawnSandboxParams, spawn_sandbox},
};

use crate::errors::AgentError;

const MAX_STDOUT_LINE_BYTES: usize = 16 * 1024 * 1024;

pub struct SandboxRunParams<'a> {
    pub run_id: &'a str,
    pub username: &'a str,
    pub role: AgentRole,
    pub model: &'a ModelId,
    pub max_context_size: u64,
    pub upstream: &'a ResolvedUpstream,
    pub harness: &'a ResolvedHarness,
    pub sandbox: &'a ResolvedSandbox,
    pub secrets: &'a HostSecrets,
    pub problem_dir: &'a Path,
    pub problem_access: FsAccessMode,
    pub preserved_home_rel: Option<&'a Path>,
    pub session_id: Option<&'a str>,
    pub resume_session: bool,
    pub output_schema: Option<&'a Value>,
    pub planner_capabilities: Option<&'a PlannerCapabilities>,
    pub system_prompt: Option<&'a str>,
    pub prompt: &'a str,
    pub timeout_secs: u64,
}

/// Signal returned by the synchronous pre-tool-use audit hook.
pub enum ToolHookAction {
    Continue,
    /// Denies only this single tool call so the harness can self-correct
    /// without terminating the turn.
    DenyTool {
        reason: String,
    },
    Abort {
        reason: String,
        audit_trace: Option<Value>,
        is_auditor_error: bool,
    },
}

pub type ToolAuditHook = Arc<
    dyn Fn(NormalizedToolCall) -> Pin<Box<dyn Future<Output = ToolHookAction> + Send>>
        + Send
        + Sync,
>;

struct HookAbortSignal {
    reason: String,
    audit_trace: Option<Value>,
    is_auditor_error: bool,
}

pub enum ExecOutcome {
    Completed {
        exit_code: Option<i32>,
        result: Option<FinalHarnessResult>,
        stderr_tail: String,
        usage: Option<TokenUsage>,
    },
    AbortedByToolHook {
        reason: String,
        partial_output: Option<String>,
        audit_trace: Option<Value>,
        is_auditor_error: bool,
        usage: Option<TokenUsage>,
    },
    Cancelled {
        reason: String,
        partial_output: Option<String>,
        usage: Option<TokenUsage>,
    },
    TimedOut {
        timeout_secs: u64,
        partial_output: Option<String>,
        usage: Option<TokenUsage>,
    },
}

struct AbortOnDrop<T>(Option<JoinHandle<T>>);

impl<T> AbortOnDrop<T> {
    fn new(handle: JoinHandle<T>) -> Self {
        Self(Some(handle))
    }

    async fn join(mut self) -> Result<T, tokio::task::JoinError> {
        self.0.take().expect("stderr handle already taken").await
    }
}

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }
}

struct AuditPauseState {
    active_hooks: usize,
    total_budget: Duration,
    elapsed_active: Duration,
    /// `Some(t)` while the agent is executing outside any audit hook;
    /// `None` while at least one audit hook is in flight.
    active_since: Option<Instant>,
}

struct AuditPauseTracker {
    state: StdMutex<AuditPauseState>,
}

impl AuditPauseTracker {
    fn new(total_budget: Duration) -> Self {
        Self {
            state: StdMutex::new(AuditPauseState {
                active_hooks: 0,
                total_budget,
                elapsed_active: Duration::ZERO,
                active_since: Some(Instant::now()),
            }),
        }
    }

    fn enter_hook(self: &Arc<Self>) -> AuditPauseGuard {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if s.active_hooks == 0
            && let Some(since) = s.active_since.take()
        {
            s.elapsed_active = s.elapsed_active.saturating_add(since.elapsed());
        }
        s.active_hooks += 1;
        drop(s);
        AuditPauseGuard {
            tracker: Arc::clone(self),
        }
    }

    /// Returns `Some(wait)` if the deadline should be extended (because an audit
    /// hook is currently running or paused time remains in the budget), or `None`
    /// once active non-audit execution reaches `total_budget`.
    fn next_deadline_wait(&self) -> Option<Duration> {
        let s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if s.active_hooks > 0 {
            return Some(Duration::from_secs(1));
        }
        let active_now = s.active_since.map(|t| t.elapsed()).unwrap_or_default();
        let elapsed = s.elapsed_active.saturating_add(active_now);
        if elapsed >= s.total_budget {
            None
        } else {
            Some(s.total_budget.saturating_sub(elapsed))
        }
    }
}

struct AuditPauseGuard {
    tracker: Arc<AuditPauseTracker>,
}

impl Drop for AuditPauseGuard {
    fn drop(&mut self) {
        let mut s = self.tracker.state.lock().unwrap_or_else(|e| e.into_inner());
        s.active_hooks = s.active_hooks.saturating_sub(1);
        if s.active_hooks == 0 && s.active_since.is_none() {
            s.active_since = Some(Instant::now());
        }
    }
}

pub async fn run_sandboxed_harness(
    params: SandboxRunParams<'_>,
    mut kill_rx: Option<oneshot::Receiver<String>>,
    tool_audit_hook: Option<ToolAuditHook>,
) -> Result<ExecOutcome, AgentError> {
    let adapter = adapter_for(params.harness.kind);

    let pause_tracker = Arc::new(AuditPauseTracker::new(Duration::from_secs(
        params.timeout_secs,
    )));

    let (mut abort_rx, audit_handler): (
        Option<mpsc::Receiver<HookAbortSignal>>,
        Option<AuditHookHandler>,
    ) = match tool_audit_hook {
        Some(hook) => {
            let (abort_tx, rx) = mpsc::channel::<HookAbortSignal>(1);
            let pause_tracker = pause_tracker.clone();
            let handler: AuditHookHandler = Arc::new(move |req: AuditHookRequest| {
                let hook = hook.clone();
                let abort_tx = abort_tx.clone();
                let pause_tracker = pause_tracker.clone();
                Box::pin(async move {
                    let _pause_guard = pause_tracker.enter_hook();
                    let classification = classify_tool_name(&req.tool_name, &req.tool_input);
                    let summary = summarize_tool_input(&req.tool_name, &req.tool_input);
                    let tc = NormalizedToolCall {
                        call_id: req.tool_use_id,
                        raw_tool_name: req.tool_name,
                        classification,
                        summary,
                        raw_input: req.tool_input,
                    };

                    match hook(tc).await {
                        ToolHookAction::Continue => AuditHookDecision::Allow,
                        ToolHookAction::DenyTool { reason } => {
                            AuditHookDecision::DenyTool { reason }
                        }
                        ToolHookAction::Abort {
                            reason,
                            audit_trace,
                            is_auditor_error,
                        } => {
                            let _ = abort_tx.try_send(HookAbortSignal {
                                reason: reason.clone(),
                                audit_trace,
                                is_auditor_error,
                            });
                            AuditHookDecision::Deny { reason }
                        }
                    }
                }) as Pin<Box<dyn Future<Output = AuditHookDecision> + Send>>
            });
            (Some(rx), Some(handler))
        }
        None => (None, None),
    };

    let mut running = spawn_sandbox(
        SpawnSandboxParams {
            run_id: params.run_id,
            username: params.username,
            model: params.model,
            upstream: params.upstream,
            secrets: params.secrets,
            sandbox: params.sandbox,
            problem_dir: params.problem_dir,
            problem_access: params.problem_access,
            preserved_home_rel: params.preserved_home_rel,
            harness_bin: &params.harness.bin,
            audit_handler,
        },
        |binding, canon_sandbox| {
            let extra_path_dirs: Vec<_> = canon_sandbox
                .runtime_ro_dirs
                .iter()
                .map(|d| {
                    if d.file_name() == Some(OsStr::new("bin")) {
                        d.clone()
                    } else {
                        d.join("bin")
                    }
                })
                .collect();
            let extra_lib_dirs = collect_runtime_lib_dirs(&canon_sandbox.runtime_ro_dirs);

            let prepared = adapter
                .prepare(&HarnessRunRequest {
                    role: params.role,
                    model: params.model,
                    fs_access: params.problem_access,
                    max_context_size: params.max_context_size,
                    output_schema: params.output_schema,
                    planner_capabilities: params.planner_capabilities,
                    additional_mounts: &canon_sandbox.additional_mounts,
                    mcps: &canon_sandbox.mcp_servers,
                    proxy: binding,
                    system_prompt: params.system_prompt,
                    prompt: params.prompt,
                    extra_path_dirs: &extra_path_dirs,
                    extra_lib_dirs: &extra_lib_dirs,
                    sandbox_home: Path::new(SANDBOX_HOME_PATH),
                    session_id: params.session_id,
                    resume_session: params.resume_session,
                })
                .map_err(|e| SandboxError::Io(std::io::Error::other(e.to_string())))?;

            Ok(HarnessPlan {
                args: prepared.args,
                env: prepared.env,
                staged_home_files: prepared.staged_home_files,
                staged_ro_files: prepared.staged_ro_files,
                stdin_payload: prepared.stdin_payload,
            })
        },
    )
    .await?;

    let stdout = running
        .stdout()
        .ok_or_else(|| AgentError::InvalidHarnessOutput("sandbox stdout not piped".into()))?;
    let stderr = running
        .stderr()
        .ok_or_else(|| AgentError::InvalidHarnessOutput("sandbox stderr not piped".into()))?;

    let harness_kind = params.harness.kind;
    // Drain stderr concurrently, keeping the last ~16 KiB so pipe buffers never deadlock.
    let stderr_task = AbortOnDrop::new(tokio::spawn(async move {
        use tokio::io::AsyncReadExt;

        const MAX_BYTES: usize = 16_384;
        let mut reader = stderr;
        let mut ring: VecDeque<u8> = VecDeque::with_capacity(MAX_BYTES);
        let mut chunk = [0u8; 4096];

        loop {
            match reader.read(&mut chunk).await {
                Ok(0) => break,
                Ok(n) => {
                    let overflow = (ring.len() + n).saturating_sub(MAX_BYTES);
                    ring.drain(..overflow);
                    ring.extend(&chunk[..n]);
                }
                Err(_) => break,
            }
        }
        let bytes: Vec<u8> = ring.into_iter().collect();
        let raw = String::from_utf8_lossy(&bytes);
        filter_harness_stderr(harness_kind, &raw)
    }));

    let mut stdout_reader = BufReader::new(stdout);
    let mut stdout_buf = Vec::new();
    let mut acc = OutputAccumulator::default();
    let deadline = tokio::time::sleep(Duration::from_secs(params.timeout_secs));
    tokio::pin!(deadline);

    let early_exit: Result<Option<ExecOutcome>, AgentError> = loop {
        tokio::select! {
            biased;
            sig_opt = recv_abort(&mut abort_rx) => {
                if let Some(sig) = sig_opt {
                    running.terminate_gracefully().await;
                    let usage = acc.usage();
                    let partial = acc.clone().finish().map(|r| r.text);
                    break Ok(Some(ExecOutcome::AbortedByToolHook {
                        reason: sig.reason,
                        partial_output: partial,
                        audit_trace: sig.audit_trace,
                        is_auditor_error: sig.is_auditor_error,
                        usage,
                    }));
                }
                abort_rx = None;
            }
            _ = &mut deadline => {
                if let Some(wait) = pause_tracker.next_deadline_wait() {
                    deadline
                        .as_mut()
                        .reset(tokio::time::Instant::now() + wait);
                    continue;
                }
                running.terminate_gracefully().await;
                let usage = acc.usage();
                let partial = acc.clone().finish().map(|r| r.text);
                break Ok(Some(ExecOutcome::TimedOut {
                    timeout_secs: params.timeout_secs,
                    partial_output: partial,
                    usage,
                }));
            }
            kill_res = recv_kill(&mut kill_rx) => {
                if let Some(reason) = kill_res {
                    running.terminate_gracefully().await;
                    let usage = acc.usage();
                    let partial = acc.clone().finish().map(|r| r.text);
                    break Ok(Some(ExecOutcome::Cancelled {
                        reason,
                        partial_output: partial,
                        usage,
                    }));
                }
                kill_rx = None;
            }
            line_res = next_lossy_line(&mut stdout_reader, &mut stdout_buf) => {
                let line = match line_res {
                    Ok(Some(line)) => line,
                    Ok(None) => break Ok(None), // EOF
                    Err(e) => break Err(AgentError::Io(e)),
                };

                for ev in adapter.parse_stdout_line(&line) {
                    if let HarnessEvent::Diagnostic { severity, message } = &ev {
                        match severity {
                            ErrorSeverity::Benign => {
                                tracing::debug!(
                                    run_id = %params.run_id,
                                    harness = ?harness_kind,
                                    %message,
                                    "ignoring benign harness diagnostic"
                                );
                            }
                            ErrorSeverity::Transient => {
                                tracing::warn!(
                                    run_id = %params.run_id,
                                    harness = ?harness_kind,
                                    %message,
                                    "transient harness retry notice"
                                );
                            }
                            ErrorSeverity::Fatal => {}
                        }
                    }
                    acc.push(&ev);
                }
            }
        }
    };

    match early_exit {
        Ok(Some(outcome)) => {
            let _ = tokio::time::timeout(Duration::from_secs(5), running.wait()).await;
            drop(stderr_task);
            return Ok(outcome);
        }
        Err(err) => {
            running.terminate_gracefully().await;
            let _ = tokio::time::timeout(Duration::from_secs(5), running.wait()).await;
            drop(stderr_task);
            return Err(err);
        }
        Ok(None) => {}
    }

    // Guard post-EOF exit wait against hung shutdowns while still honoring kill_rx.
    let exit_deadline = tokio::time::sleep(Duration::from_secs(15));
    tokio::pin!(exit_deadline);
    let status = loop {
        tokio::select! {
            biased;
            kill_res = recv_kill(&mut kill_rx) => {
                if let Some(reason) = kill_res {
                    running.terminate_gracefully().await;
                    let usage = acc.usage();
                    let partial = acc.clone().finish().map(|r| r.text);
                    drop(stderr_task);
                    return Ok(ExecOutcome::Cancelled {
                        reason,
                        partial_output: partial,
                        usage,
                    });
                }
                kill_rx = None;
            }
            _ = &mut exit_deadline => {
                tracing::warn!(
                    run_id = %params.run_id,
                    "sandbox child did not exit within 15s after stdout EOF; terminating"
                );
                running.terminate_gracefully().await;
                let usage = acc.usage();
                let partial = acc.clone().finish().map(|r| r.text);
                drop(stderr_task);
                return Ok(ExecOutcome::TimedOut {
                    timeout_secs: params.timeout_secs,
                    partial_output: partial,
                    usage,
                });
            }
            res = running.wait() => break res?,
        }
    };

    let stderr_tail = tokio::time::timeout(Duration::from_secs(2), stderr_task.join())
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or_default();
    let usage = acc.usage();

    Ok(ExecOutcome::Completed {
        exit_code: status.code(),
        result: acc.finish(),
        stderr_tail,
        usage,
    })
}

/// Controls how the ReadOnly Codex 3-tier shell filter handles Tier 3
/// (ambiguous, piped, compound, or unrecognized) commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShellFilterAmbiguousPolicy {
    /// Delegate ambiguous commands to the inner LLM auditor when present;
    /// otherwise allow them under `bwrap --ro-bind` + `pasta -4`.
    AuditOrAllow,
    /// Soft-deny ambiguous commands with guidance to run simple read-only
    /// commands (avoids slow local Auditor calls).
    SoftDeny,
}

/// In-process PreToolUse guard for ReadOnly runs without an LLM Auditor
/// (e.g., Codex Planner or ReadOnly Worker with `on_worker_tool = false`).
///
/// When `allow_shell` is `true`, `ToolCategory::ShellExec` runs through a
/// 3-tier filter (Tier 1 fast-allow, Tier 2 non-fatal `DenyTool`, Tier 3
/// governed by `ambiguous_shell_policy`), relying on `bwrap --ro-bind` +
/// `pasta -4` for kernel-level read-only/offline isolation.
pub fn read_only_guard_hook(
    allow_mcp: bool,
    allow_shell: bool,
    ambiguous_shell_policy: ShellFilterAmbiguousPolicy,
) -> ToolAuditHook {
    wrap_with_read_only_guard(allow_mcp, allow_shell, ambiguous_shell_policy, None)
}

/// Wraps an optional LLM runtime auditor with a deterministic ReadOnly pre-check.
/// - `ReadOnlySafe`: passes immediately.
/// - `McpTool`: delegates to `inner` (or continues when `None`) when `allow_mcp` is `true`.
/// - `ShellExec`: runs the 3-tier shell filter when `allow_shell` is `true`.
/// - All mutating, network, subagent, and unknown tools abort fail-closed.
pub fn wrap_with_read_only_guard(
    allow_mcp: bool,
    allow_shell: bool,
    ambiguous_shell_policy: ShellFilterAmbiguousPolicy,
    inner: Option<ToolAuditHook>,
) -> ToolAuditHook {
    Arc::new(move |tc: NormalizedToolCall| {
        let inner = inner.clone();
        Box::pin(async move {
            match tc.classification {
                ToolClassification::ReadOnlySafe => ToolHookAction::Continue,
                ToolClassification::Category(ToolCategory::McpTool) if allow_mcp => match inner {
                    Some(hook) => hook(tc).await,
                    None => ToolHookAction::Continue,
                },
                ToolClassification::Category(ToolCategory::ShellExec) if allow_shell => {
                    match classify_shell_command(&tc.raw_input) {
                        ShellFilterOutcome::FastAllow => ToolHookAction::Continue,
                        ShellFilterOutcome::SoftDeny(reason) => {
                            tracing::info!(
                                tool = %tc.raw_tool_name,
                                summary = %tc.summary,
                                %reason,
                                "soft-denied shell command in ReadOnly mode"
                            );
                            ToolHookAction::DenyTool { reason }
                        }
                        ShellFilterOutcome::Ambiguous => match ambiguous_shell_policy {
                            ShellFilterAmbiguousPolicy::AuditOrAllow => match inner {
                                Some(hook) => hook(tc).await,
                                None => ToolHookAction::Continue,
                            },
                            ShellFilterAmbiguousPolicy::SoftDeny => ToolHookAction::DenyTool {
                                reason: "compound or complex shell command rejected in ReadOnly mode; run simple single read-only commands (e.g., ls, cat, head, tail, rg, grep, find, sed -n, git status/diff/log/show)"
                                    .into(),
                            },
                        },
                    }
                }
                _ => ToolHookAction::Abort {
                    reason: format!(
                        "tool '{}' ({:?}) is blocked in ReadOnly mode",
                        tc.raw_tool_name, tc.classification
                    ),
                    audit_trace: None,
                    is_auditor_error: false,
                },
            }
        })
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ShellFilterOutcome {
    FastAllow,
    SoftDeny(String),
    Ambiguous,
}

enum ExtractedCommand {
    Shell(String),
    Argv(Vec<String>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum QuoteState {
    None,
    Single,
    Double,
}

struct ParsedShell {
    segments: Vec<Vec<String>>,
    has_expansion_or_meta: bool,
    has_file_redirect: bool,
    references_sensitive_env: bool,
    has_nul: bool,
}

fn classify_shell_command(raw_input: &Value) -> ShellFilterOutcome {
    let Some(extracted) = extract_shell_command(raw_input) else {
        return ShellFilterOutcome::Ambiguous;
    };
    match extracted {
        ExtractedCommand::Argv(argv) => {
            if let Some(reason) = check_soft_deny_segment(&argv) {
                return ShellFilterOutcome::SoftDeny(reason);
            }
            if is_fast_allow_segment(&argv) {
                ShellFilterOutcome::FastAllow
            } else {
                ShellFilterOutcome::Ambiguous
            }
        }
        ExtractedCommand::Shell(cmd) => {
            let parsed = parse_shell(&cmd);
            if parsed.has_nul {
                return ShellFilterOutcome::SoftDeny("shell command contains a NUL byte".into());
            }
            if parsed.references_sensitive_env {
                return ShellFilterOutcome::SoftDeny(
                    "referencing sandbox credential/token environment variables is blocked in ReadOnly mode"
                        .into(),
                );
            }
            if parsed.has_file_redirect {
                return ShellFilterOutcome::SoftDeny(
                    "output redirection to files is not allowed in ReadOnly mode".into(),
                );
            }
            for seg in &parsed.segments {
                if let Some(reason) = check_soft_deny_segment(seg) {
                    return ShellFilterOutcome::SoftDeny(reason);
                }
            }
            if !parsed.has_expansion_or_meta
                && parsed.segments.len() == 1
                && is_fast_allow_segment(&parsed.segments[0])
            {
                return ShellFilterOutcome::FastAllow;
            }
            ShellFilterOutcome::Ambiguous
        }
    }
}

fn extract_shell_command(raw_input: &Value) -> Option<ExtractedCommand> {
    if let Some(s) = raw_input.as_str() {
        return Some(ExtractedCommand::Shell(s.to_string()));
    }
    let obj = raw_input.as_object()?;
    if let Some(cmd_val) = obj.get("command") {
        match cmd_val {
            Value::String(s) => return Some(ExtractedCommand::Shell(s.clone())),
            Value::Array(items) => {
                let argv: Option<Vec<String>> =
                    items.iter().map(|v| v.as_str().map(String::from)).collect();
                let argv = argv?;
                if argv.is_empty() {
                    return None;
                }
                if argv.len() == 3
                    && is_shell_wrapper(&argv[0])
                    && matches!(argv[1].as_str(), "-c" | "-lc" | "-ic" | "-cl" | "-ci")
                {
                    return Some(ExtractedCommand::Shell(argv[2].clone()));
                }
                return Some(ExtractedCommand::Argv(argv));
            }
            _ => {}
        }
    }
    if let Some(s) = obj.get("cmd").and_then(Value::as_str) {
        return Some(ExtractedCommand::Shell(s.to_string()));
    }
    None
}

fn is_shell_wrapper(prog: &str) -> bool {
    matches!(
        trusted_prog_basename(prog),
        Some("sh" | "bash" | "dash" | "zsh")
    )
}

fn trusted_prog_basename(prog: &str) -> Option<&str> {
    if !prog.contains('/') {
        return Some(prog);
    }
    for prefix in ["/bin/", "/usr/bin/", "/usr/local/bin/"] {
        if let Some(rest) = prog.strip_prefix(prefix)
            && !rest.is_empty()
            && !rest.contains('/')
        {
            return Some(rest);
        }
    }
    None
}

fn parse_shell(cmd: &str) -> ParsedShell {
    let mut parsed = ParsedShell {
        segments: Vec::new(),
        has_expansion_or_meta: false,
        has_file_redirect: false,
        references_sensitive_env: false,
        has_nul: false,
    };
    let mut cur_seg: Vec<String> = Vec::new();
    let mut cur_tok = String::new();
    let mut tok_started = false;
    let mut tok_had_quote = false;
    let mut quote = QuoteState::None;
    let mut chars = cmd.char_indices().peekable();

    let flush_tok = |cur_seg: &mut Vec<String>,
                     cur_tok: &mut String,
                     tok_started: &mut bool,
                     tok_had_quote: &mut bool| {
        if *tok_started {
            cur_seg.push(std::mem::take(cur_tok));
            *tok_started = false;
            *tok_had_quote = false;
        }
    };
    let flush_seg = |segments: &mut Vec<Vec<String>>, cur_seg: &mut Vec<String>| {
        if !cur_seg.is_empty() {
            segments.push(std::mem::take(cur_seg));
        }
    };

    while let Some((idx, ch)) = chars.next() {
        if ch == '\0' {
            parsed.has_nul = true;
            parsed.has_expansion_or_meta = true;
            break;
        }

        match quote {
            QuoteState::Single => match ch {
                '\'' => quote = QuoteState::None,
                '\n' | '\r' => {
                    parsed.has_expansion_or_meta = true;
                    cur_tok.push(ch);
                }
                _ => cur_tok.push(ch),
            },
            QuoteState::Double => match ch {
                '"' => quote = QuoteState::None,
                '\\' => {
                    parsed.has_expansion_or_meta = true;
                    if let Some((_, next)) = chars.next() {
                        cur_tok.push(next);
                    }
                }
                '$' => {
                    parsed.has_expansion_or_meta = true;
                    if is_sensitive_env_expansion(&cmd[idx + ch.len_utf8()..]) {
                        parsed.references_sensitive_env = true;
                    }
                    cur_tok.push(ch);
                }
                '`' | '\n' | '\r' => {
                    parsed.has_expansion_or_meta = true;
                    cur_tok.push(ch);
                }
                _ => cur_tok.push(ch),
            },
            QuoteState::None => match ch {
                '\'' => {
                    quote = QuoteState::Single;
                    tok_started = true;
                    tok_had_quote = true;
                }
                '"' => {
                    quote = QuoteState::Double;
                    tok_started = true;
                    tok_had_quote = true;
                }
                '\\' => {
                    parsed.has_expansion_or_meta = true;
                    if let Some((_, next)) = chars.next()
                        && !matches!(next, '\n' | '\r')
                    {
                        tok_started = true;
                        cur_tok.push(next);
                    }
                }
                ' ' | '\t' => {
                    flush_tok(
                        &mut cur_seg,
                        &mut cur_tok,
                        &mut tok_started,
                        &mut tok_had_quote,
                    );
                }
                '\n' | '\r' | ';' => {
                    parsed.has_expansion_or_meta = true;
                    flush_tok(
                        &mut cur_seg,
                        &mut cur_tok,
                        &mut tok_started,
                        &mut tok_had_quote,
                    );
                    flush_seg(&mut parsed.segments, &mut cur_seg);
                }
                '|' => {
                    parsed.has_expansion_or_meta = true;
                    if chars.peek().is_some_and(|&(_, c)| c == '|') {
                        chars.next();
                    }
                    flush_tok(
                        &mut cur_seg,
                        &mut cur_tok,
                        &mut tok_started,
                        &mut tok_had_quote,
                    );
                    flush_seg(&mut parsed.segments, &mut cur_seg);
                }
                '&' => {
                    parsed.has_expansion_or_meta = true;
                    if chars.peek().is_some_and(|&(_, c)| c == '>') {
                        chars.next();
                        flush_tok(
                            &mut cur_seg,
                            &mut cur_tok,
                            &mut tok_started,
                            &mut tok_had_quote,
                        );
                        if !consume_harmless_redirect_target(&mut chars) {
                            parsed.has_file_redirect = true;
                        }
                    } else {
                        if chars.peek().is_some_and(|&(_, c)| c == '&') {
                            chars.next();
                        }
                        flush_tok(
                            &mut cur_seg,
                            &mut cur_tok,
                            &mut tok_started,
                            &mut tok_had_quote,
                        );
                        flush_seg(&mut parsed.segments, &mut cur_seg);
                    }
                }
                '>' => {
                    parsed.has_expansion_or_meta = true;
                    // Drop an immediately adjacent fd prefix (e.g., `2>/dev/null`).
                    if tok_started && !tok_had_quote && matches!(cur_tok.as_str(), "1" | "2") {
                        cur_tok.clear();
                        tok_started = false;
                        tok_had_quote = false;
                    } else {
                        flush_tok(
                            &mut cur_seg,
                            &mut cur_tok,
                            &mut tok_started,
                            &mut tok_had_quote,
                        );
                    }
                    if chars.peek().is_some_and(|&(_, c)| matches!(c, '>' | '|')) {
                        chars.next();
                    }
                    if !consume_harmless_redirect_target(&mut chars) {
                        parsed.has_file_redirect = true;
                    }
                }
                '<' | '(' | ')' | '`' | '!' | '{' | '}' => {
                    parsed.has_expansion_or_meta = true;
                    tok_started = true;
                    cur_tok.push(ch);
                }
                '$' => {
                    parsed.has_expansion_or_meta = true;
                    if is_sensitive_env_expansion(&cmd[idx + ch.len_utf8()..]) {
                        parsed.references_sensitive_env = true;
                    }
                    tok_started = true;
                    cur_tok.push(ch);
                }
                _ => {
                    tok_started = true;
                    cur_tok.push(ch);
                }
            },
        }
    }

    if quote != QuoteState::None {
        parsed.has_expansion_or_meta = true;
    }
    flush_tok(
        &mut cur_seg,
        &mut cur_tok,
        &mut tok_started,
        &mut tok_had_quote,
    );
    flush_seg(&mut parsed.segments, &mut cur_seg);
    parsed
}

fn consume_harmless_redirect_target(
    chars: &mut std::iter::Peekable<std::str::CharIndices<'_>>,
) -> bool {
    if chars.peek().is_some_and(|&(_, c)| c == '&') {
        chars.next();
        let mut fd = String::new();
        while let Some(&(_, c)) = chars.peek() {
            if c.is_ascii_alphanumeric() || c == '-' {
                fd.push(c);
                chars.next();
            } else {
                break;
            }
        }
        return matches!(fd.as_str(), "1" | "2");
    }

    while let Some(&(_, c)) = chars.peek() {
        if c == ' ' || c == '\t' {
            chars.next();
        } else {
            break;
        }
    }

    let mut target = String::new();
    let mut q = QuoteState::None;
    while let Some(&(_, c)) = chars.peek() {
        match q {
            QuoteState::Single => {
                chars.next();
                if c == '\'' {
                    q = QuoteState::None;
                } else {
                    target.push(c);
                }
            }
            QuoteState::Double => {
                chars.next();
                if c == '"' {
                    q = QuoteState::None;
                } else {
                    target.push(c);
                }
            }
            QuoteState::None => {
                if matches!(c, ' ' | '\t' | '\n' | '\r' | ';' | '|' | '&' | '>' | '<') {
                    break;
                }
                chars.next();
                match c {
                    '\'' => q = QuoteState::Single,
                    '"' => q = QuoteState::Double,
                    _ => target.push(c),
                }
            }
        }
    }

    target == "/dev/null"
}

fn is_sensitive_env_expansion(after_dollar: &str) -> bool {
    let rest = after_dollar.strip_prefix('{').unwrap_or(after_dollar);
    const SENSITIVE_EXACT: &[&str] = &[
        "SWARM_OPENAI_API_KEY",
        "SWARM_AUDIT_TOKEN",
        "SWARM_PI_API_KEY",
        "ANTHROPIC_API_KEY",
        "ANTHROPIC_AUTH_TOKEN",
        "OPENAI_API_KEY",
        "CODEX_API_KEY",
    ];
    if rest.starts_with("SWARM_MCP_TOKEN_") {
        return true;
    }
    for name in SENSITIVE_EXACT {
        if let Some(tail) = rest.strip_prefix(name)
            && !tail
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            return true;
        }
    }
    false
}

fn is_sensitive_read_path(arg: &str) -> bool {
    let mut normalized = String::with_capacity(arg.len());
    let mut prev_slash = false;
    for ch in arg.chars() {
        if ch == '/' {
            if !prev_slash {
                normalized.push('/');
            }
            prev_slash = true;
        } else {
            prev_slash = false;
            normalized.push(ch);
        }
    }
    if normalized == "/run/swarm" || normalized.starts_with("/run/swarm/") {
        return true;
    }
    if let Some(rest) = normalized.strip_prefix("/proc/") {
        return rest.split('/').any(|seg| seg == "environ");
    }
    false
}

fn check_soft_deny_segment(seg: &[String]) -> Option<String> {
    let prog = seg.first()?;
    let base = trusted_prog_basename(prog).unwrap_or(prog.as_str());
    let args = &seg[1..];

    if matches!(
        base,
        "rm" | "rmdir"
            | "mv"
            | "cp"
            | "ln"
            | "mkdir"
            | "touch"
            | "truncate"
            | "shred"
            | "dd"
            | "install"
            | "chmod"
            | "chown"
            | "chgrp"
            | "tee"
            | "patch"
            | "curl"
            | "wget"
            | "nc"
            | "netcat"
            | "ncat"
            | "socat"
            | "ssh"
            | "scp"
            | "sftp"
            | "rsync"
            | "sudo"
            | "su"
            | "doas"
    ) {
        return Some(format!(
            "command '{base}' is not allowed in ReadOnly mode; use read-only inspection commands (e.g., ls, cat, head, tail, rg, grep, find, sed -n, git status/diff/log/show)"
        ));
    }

    if matches!(base, "env" | "printenv" | "export" | "unset") {
        return Some(format!(
            "command '{base}' is blocked in ReadOnly mode; inspect repository files instead of environment variables"
        ));
    }

    if base == "git"
        && let Some(sub_idx) = git_subcommand_index(args)
        && let Some(sub) = args.get(sub_idx).map(String::as_str)
        && matches!(
            sub,
            "add"
                | "commit"
                | "push"
                | "pull"
                | "fetch"
                | "clone"
                | "checkout"
                | "switch"
                | "restore"
                | "reset"
                | "clean"
                | "rebase"
                | "merge"
                | "cherry-pick"
                | "revert"
                | "apply"
                | "am"
                | "stash"
                | "rm"
                | "mv"
                | "init"
                | "config"
                | "submodule"
                | "worktree"
        )
    {
        return Some(format!(
            "git subcommand '{sub}' is not allowed in ReadOnly mode; use read-only git commands (status, log, diff, show, ls-files, grep, blame)"
        ));
    }

    if base == "sed" && sed_has_in_place_flag(args) {
        return Some(
            "sed in-place editing (-i/--in-place) is not allowed in ReadOnly mode; use 'sed -n \"START,ENDp\" <file>' to read"
                .into(),
        );
    }

    if base == "find" && args.iter().any(|a| a == "-delete") {
        return Some("find -delete is not allowed in ReadOnly mode".into());
    }

    let is_search_tool = matches!(base, "rg" | "grep" | "egrep" | "fgrep")
        || (base == "git"
            && git_subcommand_index(args)
                .and_then(|i| args.get(i))
                .is_some_and(|s| s == "grep"));
    if !is_search_tool && args.iter().any(|a| is_sensitive_read_path(a)) {
        return Some("access to /run/swarm or /proc/*/environ is blocked in ReadOnly mode".into());
    }

    None
}

fn is_fast_allow_segment(seg: &[String]) -> bool {
    let Some(prog) = seg.first() else {
        return false;
    };
    let Some(base) = trusted_prog_basename(prog) else {
        return false;
    };
    let args = &seg[1..];

    if args.iter().any(|a| is_sensitive_read_path(a)) {
        return false;
    }

    match base {
        "ls" | "cat" | "head" | "tail" | "wc" | "stat" | "file" | "pwd" | "basename"
        | "dirname" | "realpath" | "readlink" | "du" | "df" | "uname" | "whoami" | "id" | "nl"
        | "tr" | "cut" | "diff" | "comm" | "tree" | "echo" | "printf" | "which" => true,
        "rg" | "grep" | "egrep" | "fgrep" => is_safe_search_args(base, args),
        "find" => is_safe_find_args(args),
        "sed" => is_safe_sed_args(args),
        "sort" => is_safe_sort_args(args),
        "git" => is_safe_git_args(args),
        _ => false,
    }
}

fn is_safe_search_args(base: &str, args: &[String]) -> bool {
    for arg in args {
        if arg == "--" {
            break;
        }
        if matches!(
            arg.as_str(),
            "--pre" | "--pre-glob" | "--hostname-bin" | "--file" | "-f" | "--search-zip"
        ) || arg.starts_with("--pre=")
            || arg.starts_with("--pre-glob=")
            || arg.starts_with("--hostname-bin=")
            || arg.starts_with("--file=")
        {
            return false;
        }
        if arg.starts_with('-') && !arg.starts_with("--") && arg.len() > 1 {
            let flags = &arg[1..];
            if flags.contains('f') || (base == "rg" && flags.contains('z')) {
                return false;
            }
        }
    }
    true
}

fn is_safe_find_args(args: &[String]) -> bool {
    !args.iter().any(|a| {
        matches!(
            a.as_str(),
            "-exec"
                | "-execdir"
                | "-ok"
                | "-okdir"
                | "-delete"
                | "-fls"
                | "-fprint"
                | "-fprint0"
                | "-fprintf"
                | "-files0-from"
        )
    })
}

fn sed_has_in_place_flag(args: &[String]) -> bool {
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if arg == "-e" || arg == "-f" || arg == "--expression" || arg == "--file" {
            i += 2;
            continue;
        }
        if arg == "-i" || arg == "--in-place" || arg.starts_with("--in-place=") {
            return true;
        }
        if arg.starts_with('-') && !arg.starts_with("--") && arg.len() > 1 {
            for ch in arg[1..].chars() {
                if ch == 'e' || ch == 'f' {
                    break;
                }
                if ch == 'i' {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

fn is_safe_sed_args(args: &[String]) -> bool {
    let mut saw_expr = false;
    let mut saw_end_opts = false;
    let mut i = 0;
    let mut positional_count = 0usize;

    while i < args.len() {
        let arg = args[i].as_str();
        if !saw_end_opts && arg == "--" {
            saw_end_opts = true;
            i += 1;
            continue;
        }
        if !saw_end_opts {
            if arg == "-e" || arg == "--expression" {
                let Some(script) = args.get(i + 1) else {
                    return false;
                };
                if !is_safe_sed_print_script(script) {
                    return false;
                }
                saw_expr = true;
                i += 2;
                continue;
            }
            if let Some(script) = arg.strip_prefix("--expression=") {
                if !is_safe_sed_print_script(script) {
                    return false;
                }
                saw_expr = true;
                i += 1;
                continue;
            }
            if matches!(
                arg,
                "-n" | "--quiet" | "--silent" | "-E" | "-r" | "--regexp-extended"
            ) {
                i += 1;
                continue;
            }
            if arg.starts_with('-') && arg.len() > 1 {
                return false;
            }
        }

        if !saw_expr && positional_count == 0 {
            if !is_safe_sed_print_script(arg) {
                return false;
            }
            saw_expr = true;
        }
        positional_count += 1;
        i += 1;
    }
    saw_expr
}

fn is_safe_sed_print_script(script: &str) -> bool {
    let trimmed = script.trim();
    if trimmed.is_empty() {
        return false;
    }
    let mut has_cmd = false;
    for ch in trimmed.chars() {
        match ch {
            '0'..='9' | ',' | '$' | ';' | ' ' | '\t' => {}
            'p' | 'q' => has_cmd = true,
            _ => return false,
        }
    }
    has_cmd
}

fn is_safe_sort_args(args: &[String]) -> bool {
    for arg in args {
        if arg == "--" {
            break;
        }
        if matches!(
            arg.as_str(),
            "-o" | "--output" | "--compress-program" | "-T" | "--temporary-directory"
        ) || arg.starts_with("--output=")
            || arg.starts_with("--compress-program=")
            || arg.starts_with("--temporary-directory=")
        {
            return false;
        }
        if arg.starts_with('-') && !arg.starts_with("--") && arg.len() > 1 {
            let flags = &arg[1..];
            if flags.contains('o') || flags.contains('T') {
                return false;
            }
        }
    }
    true
}

fn git_subcommand_index(args: &[String]) -> Option<usize> {
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "-C" => i += 2,
            "--no-pager" | "--literal-pathspecs" | "--no-optional-locks" => i += 1,
            a if a.starts_with('-') => return None,
            _ => return Some(i),
        }
    }
    None
}

fn is_safe_git_args(args: &[String]) -> bool {
    let Some(sub_idx) = git_subcommand_index(args) else {
        return false;
    };
    let sub = args[sub_idx].as_str();
    let sub_args = &args[sub_idx + 1..];

    if sub == "branch" {
        return sub_args.iter().all(|a| {
            matches!(
                a.as_str(),
                "-a" | "--all"
                    | "-r"
                    | "--remotes"
                    | "-v"
                    | "-vv"
                    | "--verbose"
                    | "--list"
                    | "--show-current"
                    | "--no-color"
                    | "--color"
                    | "--no-pager"
            )
        });
    }
    if sub == "tag" {
        return sub_args
            .iter()
            .all(|a| matches!(a.as_str(), "-l" | "--list" | "--no-color" | "--color"));
    }

    let allowed_sub = matches!(
        sub,
        "status"
            | "log"
            | "diff"
            | "show"
            | "ls-files"
            | "grep"
            | "blame"
            | "rev-parse"
            | "describe"
            | "shortlog"
            | "cat-file"
            | "ls-tree"
    );
    if !allowed_sub {
        return false;
    }

    for arg in sub_args {
        if arg == "--" {
            break;
        }
        if matches!(
            arg.as_str(),
            "--ext-diff" | "--textconv" | "--output" | "-O" | "--open-files-in-pager" | "--exec"
        ) || arg.starts_with("--output=")
            || arg.starts_with("--open-files-in-pager=")
            || arg.starts_with("--exec=")
            || (arg.starts_with("-O") && !arg.starts_with("--"))
        {
            return false;
        }
    }
    true
}

async fn recv_kill(kill_rx: &mut Option<oneshot::Receiver<String>>) -> Option<String> {
    match kill_rx {
        Some(rx) => rx.await.ok(),
        None => std::future::pending().await,
    }
}

async fn recv_abort(
    abort_rx: &mut Option<mpsc::Receiver<HookAbortSignal>>,
) -> Option<HookAbortSignal> {
    match abort_rx {
        Some(rx) => rx.recv().await,
        None => std::future::pending().await,
    }
}

async fn next_lossy_line<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
) -> std::io::Result<Option<String>> {
    buf.clear();
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            break;
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let to_copy = pos + 1;
            if buf.len() + to_copy > MAX_STDOUT_LINE_BYTES {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("sandbox stdout line exceeded {MAX_STDOUT_LINE_BYTES} bytes"),
                ));
            }
            buf.extend_from_slice(&available[..to_copy]);
            reader.consume(to_copy);
            break;
        }
        let len = available.len();
        if buf.len() + len > MAX_STDOUT_LINE_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("sandbox stdout line exceeded {MAX_STDOUT_LINE_BYTES} bytes"),
            ));
        }
        buf.extend_from_slice(available);
        reader.consume(len);
    }
    if buf.last() == Some(&b'\n') {
        buf.pop();
        if buf.last() == Some(&b'\r') {
            buf.pop();
        }
    }
    Ok(Some(String::from_utf8_lossy(buf).into_owned()))
}

fn collect_runtime_lib_dirs(runtime_ro_dirs: &[PathBuf]) -> Vec<PathBuf> {
    collect_runtime_lib_dirs_with(runtime_ro_dirs, |p| p.is_dir())
}

fn collect_runtime_lib_dirs_with<F>(runtime_ro_dirs: &[PathBuf], is_dir: F) -> Vec<PathBuf>
where
    F: Fn(&Path) -> bool,
{
    let mut out: Vec<PathBuf> = Vec::new();
    let mut push_unique = |p: PathBuf| {
        if !out.contains(&p) {
            out.push(p);
        }
    };

    for d in runtime_ro_dirs {
        let name = d.file_name();
        if name == Some(OsStr::new("lib")) || name == Some(OsStr::new("lib64")) {
            push_unique(d.clone());
        } else if name != Some(OsStr::new("bin")) {
            // Prefer lib64 over lib on 64-bit Linux when both exist.
            for child in ["lib64", "lib"] {
                let candidate = d.join(child);
                if is_dir(&candidate) {
                    push_unique(candidate);
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn sample_call(raw_tool_name: &str) -> NormalizedToolCall {
        let raw_input = Value::Null;
        let classification = classify_tool_name(raw_tool_name, &raw_input);
        NormalizedToolCall {
            call_id: None,
            raw_tool_name: raw_tool_name.to_string(),
            classification,
            summary: raw_tool_name.to_string(),
            raw_input,
        }
    }

    fn sample_shell_call(raw_input: Value) -> NormalizedToolCall {
        let classification = classify_tool_name("Bash", &raw_input);
        NormalizedToolCall {
            call_id: None,
            raw_tool_name: "Bash".to_string(),
            classification,
            summary: "Bash".to_string(),
            raw_input,
        }
    }

    #[tokio::test]
    async fn read_only_guard_supports_codex_shell_while_blocking_mutating_and_unknown_tools() {
        let strict = read_only_guard_hook(false, false, ShellFilterAmbiguousPolicy::AuditOrAllow);
        assert!(matches!(
            strict(sample_call("Bash")).await,
            ToolHookAction::Abort { .. }
        ));

        let codex_guard =
            read_only_guard_hook(false, true, ShellFilterAmbiguousPolicy::AuditOrAllow);
        assert!(matches!(
            codex_guard(sample_call("Read")).await,
            ToolHookAction::Continue
        ));

        // Tier 1: Fast-allow safe single read-only commands
        for allowed in [
            serde_json::json!({ "command": "ls -la" }),
            serde_json::json!({ "command": ["bash", "-lc", "rg \"foo|bar\" src/"] }),
            serde_json::json!({ "command": "sed -n '1,120p' src/main.rs" }),
            serde_json::json!({ "command": "find . -maxdepth 2 -name '*.rs'" }),
            serde_json::json!({ "command": "git -C /tmp/repo status" }),
            serde_json::json!({ "command": "git branch --show-current" }),
            serde_json::json!({ "command": "rg SWARM_AUDIT_TOKEN src/" }),
        ] {
            assert!(
                matches!(
                    codex_guard(sample_shell_call(allowed.clone())).await,
                    ToolHookAction::Continue
                ),
                "expected Tier 1 fast-allow for {allowed}"
            );
        }

        // Tier 2: Non-fatal soft-deny for obvious writes, network, env dumps, and sensitive paths
        for soft_denied in [
            serde_json::json!({ "command": "rm -rf build" }),
            serde_json::json!({ "command": "ls -la && rm README.md" }),
            serde_json::json!({ "command": "echo hi > notes.txt" }),
            serde_json::json!({ "command": "echo hi | tee /tmp/out" }),
            serde_json::json!({ "command": "env" }),
            serde_json::json!({ "command": "echo \"$SWARM_OPENAI_API_KEY\"" }),
            serde_json::json!({ "command": "cat /proc/self/environ" }),
            serde_json::json!({ "command": "cat /run/swarm/mcp.json" }),
            serde_json::json!({ "command": "sed -i 's/a/b/' src/main.rs" }),
            serde_json::json!({ "command": "find . -name '*.tmp' -delete" }),
            serde_json::json!({ "command": "git -C /tmp/repo commit -m test" }),
        ] {
            assert!(
                matches!(
                    codex_guard(sample_shell_call(soft_denied.clone())).await,
                    ToolHookAction::DenyTool { .. }
                ),
                "expected Tier 2 DenyTool for {soft_denied}"
            );
        }

        // Mutating, network, subagent, and unknown non-shell tools still abort fail-closed.
        for blocked in [
            "Write",
            "Edit",
            "delete_file",
            "WebFetch",
            "Task",
            "UnknownTool",
        ] {
            assert!(
                matches!(
                    codex_guard(sample_call(blocked)).await,
                    ToolHookAction::Abort { .. }
                ),
                "expected '{blocked}' to remain blocked in ReadOnly mode"
            );
        }

        // Tier 3 (AuditOrAllow + inner auditor): pipes & complex commands delegate to inner;
        // Tier 1 fast-allows without calling inner; Tier 2 soft-denies without calling inner.
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_ref = calls.clone();
        let inner: ToolAuditHook = Arc::new(move |_| {
            let calls_ref = calls_ref.clone();
            Box::pin(async move {
                calls_ref.fetch_add(1, Ordering::SeqCst);
                ToolHookAction::Abort {
                    reason: "denied by inner auditor".into(),
                    audit_trace: None,
                    is_auditor_error: false,
                }
            })
        });
        let wrapped = wrap_with_read_only_guard(
            false,
            true,
            ShellFilterAmbiguousPolicy::AuditOrAllow,
            Some(inner),
        );
        assert!(matches!(
            wrapped(sample_shell_call(
                serde_json::json!({ "command": "ls -la" })
            ))
            .await,
            ToolHookAction::Continue
        ));
        assert!(matches!(
            wrapped(sample_shell_call(
                serde_json::json!({ "command": "rm foo" })
            ))
            .await,
            ToolHookAction::DenyTool { .. }
        ));
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        for ambiguous in [
            serde_json::json!({ "command": "rg foo src/ | head -n 40" }),
            serde_json::json!({ "command": "ls foo 2>/dev/null" }),
            serde_json::json!({ "command": "python3 -c 'print(1)'" }),
            serde_json::json!({ "command": "rg --pre=/tmp/x foo ." }),
        ] {
            assert!(
                matches!(
                    wrapped(sample_shell_call(ambiguous.clone())).await,
                    ToolHookAction::Abort { reason, .. } if reason == "denied by inner auditor"
                ),
                "expected Tier 3 delegation to inner auditor for {ambiguous}"
            );
        }
        assert_eq!(calls.load(Ordering::SeqCst), 4);

        // Tier 3 (SoftDeny policy): rejects ambiguous commands non-fatally.
        let strict_amb = read_only_guard_hook(false, true, ShellFilterAmbiguousPolicy::SoftDeny);
        assert!(matches!(
            strict_amb(sample_shell_call(
                serde_json::json!({ "command": "rg foo src/ | head -n 40" })
            ))
            .await,
            ToolHookAction::DenyTool { .. }
        ));
    }

    #[tokio::test]
    async fn audit_pause_tracker_excludes_hook_time_from_budget() {
        let tracker = Arc::new(AuditPauseTracker::new(Duration::from_millis(200)));

        // Enter hook immediately; sleep longer than the entire budget while paused.
        let guard = tracker.enter_hook();
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert!(tracker.next_deadline_wait().is_some());

        // Overlapping hook keeps timer paused until both finish.
        let guard2 = tracker.enter_hook();
        drop(guard);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(tracker.next_deadline_wait().is_some());
        drop(guard2);

        // Once both finish, nearly the full 200ms budget remains.
        let rem = tracker
            .next_deadline_wait()
            .expect("budget should remain after hook finishes");
        assert!(rem > Duration::from_millis(100), "remaining was {rem:?}");

        // After the remaining budget elapses with no hook active, it expires.
        tokio::time::sleep(Duration::from_millis(220)).await;
        assert!(tracker.next_deadline_wait().is_none());
    }

    #[test]
    fn collect_runtime_lib_dirs_mirrors_lib_and_lib64_and_deduplicates() {
        let dirs = vec![
            PathBuf::from("/opt/tool-both"),
            PathBuf::from("/opt/tool-lib-only"),
            PathBuf::from("/opt/direct/lib"),
            PathBuf::from("/opt/direct64/lib64"),
            PathBuf::from("/opt/only-bin/bin"),
            PathBuf::from("/opt/tool-both/lib"), // duplicate of child from /opt/tool-both
        ];

        let existing = [
            Path::new("/opt/tool-both/lib64"),
            Path::new("/opt/tool-both/lib"),
            Path::new("/opt/tool-lib-only/lib"),
        ];

        let resolved = collect_runtime_lib_dirs_with(&dirs, |p| existing.contains(&p));
        assert_eq!(
            resolved,
            vec![
                PathBuf::from("/opt/tool-both/lib64"),
                PathBuf::from("/opt/tool-both/lib"),
                PathBuf::from("/opt/tool-lib-only/lib"),
                PathBuf::from("/opt/direct/lib"),
                PathBuf::from("/opt/direct64/lib64"),
            ]
        );
    }
}
