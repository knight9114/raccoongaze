use std::collections::VecDeque;
use std::ffi::OsStr;
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

use swarm_core::config::effective::{
    PlannerCapabilities, ResolvedHarness, ResolvedSandbox, ResolvedUpstream,
};
use swarm_core::config::host::HostSecrets;
use swarm_core::config::primitives::ToolCategory;
use swarm_core::config::primitives::{AgentRole, FsAccessMode, ModelId};
use swarm_core::protocol::TokenUsage;
use swarm_harnesses::ToolClassification;
use swarm_harnesses::{
    FinalHarnessResult, HarnessRunRequest, NormalizedToolCall, OutputAccumulator, adapter_for,
    classify_tool_name, summarize_tool_input,
};
use swarm_sandbox::runner::{HarnessPlan, SpawnSandboxParams, spawn_sandbox};
use swarm_sandbox::{
    AuditHookDecision, AuditHookHandler, AuditHookRequest, SANDBOX_HOME_PATH, SandboxError,
};

use crate::errors::AgentError;

const MAX_STDOUT_LINE_BYTES: usize = 16 * 1024 * 1024;

pub struct SandboxRunParams<'a> {
    pub run_id: &'a str,
    pub username: &'a str,
    pub role: AgentRole,
    pub model: &'a ModelId,
    pub upstream: &'a ResolvedUpstream,
    pub harness: &'a ResolvedHarness,
    pub sandbox: &'a ResolvedSandbox,
    pub secrets: &'a HostSecrets,
    pub project_dir: &'a Path,
    pub project_access: FsAccessMode,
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

pub async fn run_sandboxed_harness(
    params: SandboxRunParams<'_>,
    mut kill_rx: Option<oneshot::Receiver<String>>,
    tool_audit_hook: Option<ToolAuditHook>,
) -> Result<ExecOutcome, AgentError> {
    let adapter = adapter_for(params.harness.kind);

    let (mut abort_rx, audit_handler): (
        Option<mpsc::Receiver<HookAbortSignal>>,
        Option<AuditHookHandler>,
    ) = match tool_audit_hook {
        Some(hook) => {
            let (abort_tx, rx) = mpsc::channel::<HookAbortSignal>(1);
            let handler: AuditHookHandler = Arc::new(move |req: AuditHookRequest| {
                let hook = hook.clone();
                let abort_tx = abort_tx.clone();
                Box::pin(async move {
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
            project_dir: params.project_dir,
            project_access: params.project_access,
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

            let prepared = adapter
                .prepare(&HarnessRunRequest {
                    role: params.role,
                    model: params.model,
                    fs_access: params.project_access,
                    output_schema: params.output_schema,
                    planner_capabilities: params.planner_capabilities,
                    additional_mounts: &canon_sandbox.additional_mounts,
                    mcp_servers: &canon_sandbox.mcp_servers,
                    proxy: binding,
                    system_prompt: params.system_prompt,
                    prompt: params.prompt,
                    extra_path_dirs: &extra_path_dirs,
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
        String::from_utf8_lossy(&bytes).into_owned()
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

    let status = running.wait().await?;
    let stderr_tail = stderr_task.join().await.unwrap_or_default();
    let usage = acc.usage();

    Ok(ExecOutcome::Completed {
        exit_code: status.code(),
        result: acc.finish(),
        stderr_tail,
        usage,
    })
}

/// In-process PreToolUse guard for ReadOnly runs without an LLM Auditor
/// (e.g., Codex Planner or ReadOnly Worker with `on_worker_tool = false`).
///
/// When `allow_shell` is `true` (used for Codex, which generally inspects files
/// via `Bash` rather than separate Read/Grep/Glob tools), `ToolCategory::ShellExec`
/// is permitted and relies on `bwrap --ro-bind` + `pasta -4` for read-only/offline isolation.
pub fn read_only_guard_hook(allow_mcp: bool, allow_shell: bool) -> ToolAuditHook {
    wrap_with_read_only_guard(allow_mcp, allow_shell, None)
}

/// Wraps an optional LLM runtime auditor with a deterministic ReadOnly pre-check.
/// `ReadOnlySafe` tools pass immediately; `McpTool` delegates to `inner` when allowed;
/// `ShellExec` delegates to `inner` (or continues when `inner` is `None`) when `allow_shell`
/// is `true`; all mutating, network, subagent, and unknown tools abort deterministically.
pub fn wrap_with_read_only_guard(
    allow_mcp: bool,
    allow_shell: bool,
    inner: Option<ToolAuditHook>,
) -> ToolAuditHook {
    Arc::new(move |tc: NormalizedToolCall| {
        let inner = inner.clone();
        Box::pin(async move {
            match tc.classification {
                ToolClassification::ReadOnlySafe => ToolHookAction::Continue,
                ToolClassification::Category(cat)
                    if (cat == ToolCategory::McpTool && allow_mcp)
                        || (cat == ToolCategory::ShellExec && allow_shell) =>
                {
                    match inner {
                        Some(hook) => hook(tc).await,
                        None => ToolHookAction::Continue,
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

    #[tokio::test]
    async fn read_only_guard_supports_codex_shell_while_blocking_mutating_and_unknown_tools() {
        let strict = read_only_guard_hook(false, false);
        assert!(matches!(
            strict(sample_call("Bash")).await,
            ToolHookAction::Abort { .. }
        ));

        let codex_guard = read_only_guard_hook(false, true);
        assert!(matches!(
            codex_guard(sample_call("Read")).await,
            ToolHookAction::Continue
        ));
        assert!(matches!(
            codex_guard(sample_call("Bash")).await,
            ToolHookAction::Continue
        ));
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

        // With an inner auditor hook, ShellExec must delegate to inner rather than bypassing it.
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
        let wrapped = wrap_with_read_only_guard(false, true, Some(inner));
        assert!(matches!(
            wrapped(sample_call("Bash")).await,
            ToolHookAction::Abort { reason, .. } if reason == "denied by inner auditor"
        ));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }
}
