use std::collections::VecDeque;
use std::ffi::OsStr;
use std::future::Future;
use std::path::Path;
use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::sync::oneshot;

use swarm_core::config::effective::{
    PlannerCapabilities, ResolvedHarness, ResolvedSandbox, ResolvedUpstream,
};
use swarm_core::config::host::HostSecrets;
use swarm_core::config::primitives::{AgentRole, FsAccessMode, ModelId};
use swarm_harnesses::{
    adapter_for, FinalHarnessResult, HarnessEvent, HarnessRunRequest, NormalizedToolCall,
    OutputAccumulator,
};
use swarm_sandbox::runner::{HarnessPlan, SpawnSandboxParams, spawn_sandbox};
use swarm_sandbox::{SANDBOX_HOME_PATH, SandboxError};

use crate::errors::AgentError;

pub struct SandboxRunParams<'a> {
    pub run_id: &'a str,
    pub role: AgentRole,
    pub model: &'a ModelId,
    pub upstream: &'a ResolvedUpstream,
    pub harness: &'a ResolvedHarness,
    pub sandbox: &'a ResolvedSandbox,
    pub secrets: &'a HostSecrets,
    pub project_dir: &'a Path,
    pub project_access: FsAccessMode,
    pub output_schema: Option<&'a Value>,
    pub planner_capabilities: Option<&'a PlannerCapabilities>,
    pub system_prompt: Option<&'a str>,
    pub prompt: &'a str,
    pub timeout_secs: u64,
}

/// Signal returned by the live `on_tool_call` hook.
pub enum ToolHookAction {
    Continue,
    Abort {
        reason: String,
        audit_trace: Option<Value>,
        is_auditor_error: bool,
    },
}

pub enum ExecOutcome {
    Completed {
        exit_code: Option<i32>,
        result: Option<FinalHarnessResult>,
        stderr_tail: String,
    },
    AbortedByToolHook {
        reason: String,
        partial_output: Option<String>,
        audit_trace: Option<Value>,
        is_auditor_error: bool,
    },
    Cancelled {
        reason: String,
        partial_output: Option<String>,
    },
    TimedOut {
        timeout_secs: u64,
        partial_output: Option<String>,
    },
}

pub async fn run_sandboxed_harness<F, Fut>(
    params: SandboxRunParams<'_>,
    mut kill_rx: Option<oneshot::Receiver<String>>,
    mut on_tool_call: F,
) -> Result<ExecOutcome, AgentError>
where
    F: FnMut(NormalizedToolCall) -> Fut,
    Fut: Future<Output = ToolHookAction>,
{
    let adapter = adapter_for(params.harness.kind);
    let extra_path_dirs: Vec<_> = params
        .sandbox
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

    let mut running = spawn_sandbox(
        SpawnSandboxParams {
            run_id: params.run_id,
            model: params.model,
            upstream: params.upstream,
            secrets: params.secrets,
            sandbox: params.sandbox,
            project_dir: params.project_dir,
            project_access: params.project_access,
            harness_bin: &params.harness.bin,
        },
        |binding| {
            let prepared = adapter
                .prepare(&HarnessRunRequest {
                    role: params.role,
                    model: params.model,
                    fs_access: params.project_access,
                    output_schema: params.output_schema,
                    planner_capabilities: params.planner_capabilities,
                    additional_mounts: &params.sandbox.additional_mounts,
                    mcp_servers: &params.sandbox.mcp_servers,
                    proxy: binding,
                    system_prompt: params.system_prompt,
                    prompt: params.prompt,
                    extra_path_dirs: &extra_path_dirs,
                    sandbox_home: Path::new(SANDBOX_HOME_PATH),
                })
                .map_err(|e| SandboxError::Io(std::io::Error::other(e.to_string())))?;

            Ok(HarnessPlan {
                args: prepared.args,
                env: prepared.env,
                staged_home_files: prepared.staged_home_files,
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
    let stderr_task = tokio::spawn(async move {
        const MAX_BYTES: usize = 16_384;
        let mut lines = BufReader::new(stderr).lines();
        let mut ring: VecDeque<String> = VecDeque::new();
        let mut total_bytes: usize = 0;

        while let Ok(Some(line)) = lines.next_line().await {
            total_bytes += line.len() + 1;
            ring.push_back(line);
            while total_bytes > MAX_BYTES {
                if let Some(dropped) = ring.pop_front() {
                    total_bytes = total_bytes.saturating_sub(dropped.len() + 1);
                } else {
                    break;
                }
            }
        }
        ring.into_iter().collect::<Vec<_>>().join("\n")
    });

    let mut stdout_lines = BufReader::new(stdout).lines();
    let mut acc = OutputAccumulator::default();
    let deadline = tokio::time::sleep(Duration::from_secs(params.timeout_secs));
    tokio::pin!(deadline);

    let early_exit: Result<Option<ExecOutcome>, AgentError> = 'abort_hook: loop {
        tokio::select! {
            _ = &mut deadline => {
                running.kill_process_group();
                let partial = acc.clone().finish().map(|r| r.text);
                break Ok(Some(ExecOutcome::TimedOut {
                    timeout_secs: params.timeout_secs,
                    partial_output: partial,
                }));
            }
            kill_res = recv_kill(&mut kill_rx) => {
                if let Some(reason) = kill_res {
                    running.kill_process_group();
                    let partial = acc.clone().finish().map(|r| r.text);
                    break Ok(Some(ExecOutcome::Cancelled {
                        reason,
                        partial_output: partial,
                    }));
                }
                kill_rx = None;
            }
            line_res = stdout_lines.next_line() => {
                let line = match line_res {
                    Ok(Some(line)) => line,
                    Ok(None) => break Ok(None), // EOF
                    Err(e) => break Err(AgentError::Io(e)),
                };

                let events = adapter.parse_stdout_line(&line);
                for ev in events {
                    acc.push(&ev);
                    if let HarnessEvent::ToolCall(tc) = ev {
                        let hook_fut = on_tool_call(tc);
                        tokio::pin!(hook_fut);

                        let action = loop {
                            tokio::select! {
                                _ = &mut deadline => {
                                    running.kill_process_group();
                                    let partial = acc.clone().finish().map(|r| r.text);
                                    break 'abort_hook Ok(Some(ExecOutcome::TimedOut {
                                        timeout_secs: params.timeout_secs,
                                        partial_output: partial,
                                    }));
                                }
                                kill_res = recv_kill(&mut kill_rx) => {
                                    if let Some(reason) = kill_res {
                                        running.kill_process_group();
                                        let partial = acc.clone().finish().map(|r| r.text);
                                        break 'abort_hook Ok(Some(ExecOutcome::Cancelled {
                                            reason,
                                            partial_output: partial,
                                        }));
                                    }
                                    kill_rx = None;
                                }
                                act = &mut hook_fut => break act,
                            }
                        };

                        if let ToolHookAction::Abort {
                            reason,
                            audit_trace,
                            is_auditor_error,
                        } = action
                        {
                            running.kill_process_group();
                            let partial = acc.clone().finish().map(|r| r.text);
                            break 'abort_hook Ok(Some(ExecOutcome::AbortedByToolHook {
                                reason,
                                partial_output: partial,
                                audit_trace,
                                is_auditor_error,
                            }));
                        }
                    }
                }
            }
        }
    };

    match early_exit {
        Ok(Some(outcome)) => {
            let _ = tokio::time::timeout(Duration::from_secs(5), running.wait()).await;
            stderr_task.abort();
            return Ok(outcome);
        }
        Err(err) => {
            running.kill_process_group();
            let _ = tokio::time::timeout(Duration::from_secs(5), running.wait()).await;
            stderr_task.abort();
            return Err(err);
        }
        Ok(None) => {}
    }

    let status = running.wait().await?;
    let stderr_tail = stderr_task.await.unwrap_or_default();

    Ok(ExecOutcome::Completed {
        exit_code: status.code(),
        result: acc.finish(),
        stderr_tail,
    })
}

async fn recv_kill(kill_rx: &mut Option<oneshot::Receiver<String>>) -> Option<String> {
    match kill_rx {
        Some(rx) => rx.await.ok(),
        None => std::future::pending().await,
    }
}
