use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Instant;

use tokio::sync::oneshot;
use uuid::Uuid;

use swarm_core::config::effective::EffectiveAuditorConfig;
use swarm_core::config::host::HostSecrets;
use swarm_core::config::primitives::{AgentRole, FsAccessMode, HarnessKind};
use swarm_core::protocol::{AuditDecision, ProblemId, TaskId};
use swarm_core::state::TaskFailureReason;
use swarm_harnesses::{NormalizedToolCall, requires_runtime_audit};
use swarm_store::{WorkerClaimOutcome, WorkerCompletion};

use crate::auditor::{AuditorClientCache, RuntimeAuditParams, audit_runtime_tool_call};
use crate::client::ControlPlaneClient;
use crate::errors::AgentError;
use crate::exec::{
    ExecOutcome, SandboxRunParams, ShellFilterAmbiguousPolicy, ToolAuditHook, ToolHookAction, run_sandboxed_harness, wrap_with_read_only_guard,
};
use crate::prompts::{worker_system_prompt, worker_task_prompt};

/// Handles `SseEvent::DispatchWorker`: claims the task (receiving frozen `EffectiveWorkerConfig`),
/// executes the harness with synchronous pre-tool-use auditing, handles external `KillWorker`
/// cancellation, and reports `WorkerCompletion` back to `swarm-server`.
pub async fn run_worker_task(
    client: &ControlPlaneClient,
    secrets: &HostSecrets,
    auditor_clients: Arc<AuditorClientCache>,
    problem_id: &ProblemId,
    task_id: &TaskId,
    mut kill_rx: oneshot::Receiver<String>,
    resolve_auditor: impl Fn(
        &swarm_core::config::turns::ProblemSpec,
    ) -> Result<EffectiveAuditorConfig, AgentError>,
) -> Result<(), AgentError> {
    if let Ok(reason) = kill_rx.try_recv() {
        tracing::info!(task = %task_id.0, %reason, "worker task cancelled before claim");
        report_cancelled_best_effort(client, problem_id, task_id, None).await;
        return Ok(());
    }

    let Some(claim_outcome) = client.claim_worker_task(problem_id, task_id).await? else {
        // If KillWorker arrived while claim was in flight, the server moved the task to
        // Cancelling (causing 409 on claim); report Cancelled so the slot is freed.
        if kill_rx.try_recv().is_ok() {
            tracing::info!(task = %task_id.0, "worker task cancelled during claim; confirming cancellation");
            report_cancelled_best_effort(client, problem_id, task_id, None).await;
        } else {
            tracing::debug!(task = %task_id.0, "worker task already claimed or cancelled");
        }
        return Ok(());
    };

    let cfg = match claim_outcome {
        WorkerClaimOutcome::Claimed {
            effective_config, ..
        } => effective_config,
        WorkerClaimOutcome::RejectedByPolicy { error, .. } => {
            tracing::warn!(task = %task_id.0, %error, "worker task rejected by latest policy at claim");
            return Ok(());
        }
    };

    let turn_started = Instant::now();
    tracing::info!(
        problem = %problem_id.0,
        model = %cfg.model().0,
        fs_access_mode = %cfg.fs_access_mode(),
        timeout_secs = cfg.timeout_secs(),
        "starting worker turn"
    );

    if let Ok(reason) = kill_rx.try_recv() {
        tracing::info!(task = %task_id.0, %reason, "worker task cancelled immediately after claim");
        report_cancelled_best_effort(client, problem_id, task_id, None).await;
        return Ok(());
    }

    // Resolve the Auditor config upfront if runtime tool auditing is active for this worker.
    let setup: Result<_, AgentError> = async {
        let view = client.get_problem_view(problem_id).await?;
        let task_spec = client.get_task_spec(problem_id, task_id).await?;
        let audit_cfg = cfg.runtime_audit();
        let auditor_cfg = if audit_cfg.enabled {
            Some(Arc::new(resolve_auditor(&view.spec)?))
        } else {
            None
        };
        Ok((view, task_spec, auditor_cfg))
    }
    .await;

    let (view, task_spec, auditor_cfg) = match setup {
        Ok(v) => v,
        Err(err) => {
            let _ = client
                .complete_worker_task(
                    problem_id,
                    task_id,
                    &WorkerCompletion::Failed {
                        reason: TaskFailureReason::ExecutionFailed {
                            error: format!("worker setup failed after claim: {err}"),
                        },
                        output_text: None,
                        audit_trace: None,
                        usage: None,
                    },
                )
                .await;
            return Err(err);
        }
    };

    if let Ok(reason) = kill_rx.try_recv() {
        tracing::info!(task = %task_id.0, %reason, "worker task cancelled before sandbox spawn");
        report_cancelled_best_effort(client, problem_id, task_id, None).await;
        return Ok(());
    }

    let audit_cfg = cfg.runtime_audit();
    let reviewed_tools = Arc::new(audit_cfg.reviewed_tools.clone());
    let fail_closed = audit_cfg.fail_closed_on_error;
    let problem_spec = Arc::new(view.spec.clone());
    let task_spec_arc = Arc::new(task_spec.clone());
    let secrets_arc = Arc::new(secrets.clone());
    let sys_prompt = worker_system_prompt(&task_spec);
    let task_prompt = worker_task_prompt(&view.spec, &task_spec);
    let run_uuid = Uuid::now_v7().to_string();
    let run_id = format!("work-{}-{run_uuid}", task_id.0);

    let tool_audit_hook: Option<ToolAuditHook> = auditor_cfg.map(|auditor| {
        let client = client.clone();
        let secrets = secrets_arc.clone();
        let auditor_clients = auditor_clients.clone();
        let problem_id = problem_id.clone();
        let task_id = task_id.clone();
        let problem_spec = problem_spec.clone();
        let task_spec = task_spec_arc.clone();
        let reviewed_tools = reviewed_tools.clone();

        Arc::new(
            move |tool_call: NormalizedToolCall|
                  -> Pin<Box<dyn Future<Output = ToolHookAction> + Send>> {
                let client = client.clone();
                let secrets = secrets.clone();
                let auditor_clients = auditor_clients.clone();
                let auditor = auditor.clone();
                let problem_id = problem_id.clone();
                let task_id = task_id.clone();
                let problem_spec = problem_spec.clone();
                let task_spec = task_spec.clone();
                let reviewed_tools = reviewed_tools.clone();

                Box::pin(async move {
                    if !requires_runtime_audit(tool_call.classification, &reviewed_tools) {
                        return ToolHookAction::Continue;
                    }

                    tracing::info!(
                        task = %task_id.0,
                        tool = %tool_call.raw_tool_name,
                        "auditing worker tool call via synchronous pre-execution hook"
                    );

                    match audit_runtime_tool_call(RuntimeAuditParams {
                        client: &client,
                        http_cache: &auditor_clients,
                        auditor_cfg: &auditor,
                        secrets: &secrets,
                        problem_id: &problem_id,
                        task_id: &task_id,
                        problem_spec: &problem_spec,
                        task_spec: &task_spec,
                        tool_call: &tool_call,
                        fail_closed_on_error: fail_closed,
                    })
                    .await
                    {
                        Ok(out) => match out.decision {
                            AuditDecision::Approved => ToolHookAction::Continue,
                            AuditDecision::Denied { reason, .. } => ToolHookAction::Abort {
                                reason,
                                audit_trace: Some(out.trace),
                                is_auditor_error: false,
                            },
                        },
                        Err(err) if fail_closed => ToolHookAction::Abort {
                            reason: format!("runtime auditor failed (fail-closed): {err}"),
                            audit_trace: Some(serde_json::json!({ "error": err.to_string() })),
                            is_auditor_error: true,
                        },
                        Err(err) => {
                            tracing::warn!(
                                task = %task_id.0,
                                error = %err,
                                "runtime auditor errored (fail_closed_on_error=false); continuing"
                            );
                            ToolHookAction::Continue
                        }
                    }
                })
            },
        ) as ToolAuditHook
    });
    let tool_audit_hook: Option<ToolAuditHook> = if cfg.fs_access_mode() == FsAccessMode::ReadOnly
        && cfg.harness().kind == HarnessKind::Codex
    {
        Some(wrap_with_read_only_guard(
            !cfg.sandbox().mcp_servers.is_empty(),
            true,
            ShellFilterAmbiguousPolicy::AuditOrAllow,
            tool_audit_hook,
        ))
    } else {
        tool_audit_hook
    };

    let home_rel = std::path::PathBuf::from(&problem_id.0)
        .join("workers")
        .join(&run_id);

    let exec_result = run_sandboxed_harness(
        SandboxRunParams {
            run_id: &run_id,
            username: &cfg.provenance().username,
            role: AgentRole::Worker,
            model: cfg.model(),
            max_context_size: cfg.max_context_size(),
            upstream: cfg.upstream(),
            harness: cfg.harness(),
            sandbox: cfg.sandbox(),
            secrets,
            problem_dir: cfg.problem_dir(),
            problem_access: cfg.fs_access_mode(),
            output_schema: None,
            planner_capabilities: None,
            system_prompt: Some(&sys_prompt),
            prompt: &task_prompt,
            timeout_secs: cfg.timeout_secs(),
            preserved_home_rel: Some(&home_rel),
            session_id: Some(&run_uuid),
            resume_session: false,
        },
        Some(kill_rx),
        tool_audit_hook,
    )
    .await;

    let completion = match exec_result {
        Ok(ExecOutcome::Completed {
            exit_code: Some(0),
            result: Some(res),
            usage,
            ..
        }) if !res.is_error => WorkerCompletion::Completed {
            output_text: res.text,
            usage,
        },
        Ok(ExecOutcome::Completed {
            exit_code,
            result,
            stderr_tail,
            usage,
        }) => {
            let output_text = result.as_ref().map(|r| r.text.clone());
            let mut parts = Vec::new();
            if exit_code != Some(0) {
                parts.push(format!("exit_code={exit_code:?}"));
            }
            if let Some(res) = &result
                && res.is_error
            {
                parts.push(format!("harness_error={}", res.text));
            }
            if !stderr_tail.is_empty() {
                parts.push(format!("stderr={stderr_tail}"));
            }
            let error = if parts.is_empty() {
                "worker exited with no output".to_string()
            } else {
                parts.join("; ")
            };
            WorkerCompletion::Failed {
                reason: TaskFailureReason::ExecutionFailed { error },
                output_text,
                audit_trace: None,
                usage,
            }
        }
        Ok(ExecOutcome::AbortedByToolHook {
            reason,
            partial_output,
            audit_trace,
            is_auditor_error,
            usage,
        }) => {
            let failure_reason = if is_auditor_error {
                TaskFailureReason::AuditorErrorFailClosed { error: reason }
            } else {
                TaskFailureReason::RuntimeAuditKilled { reason }
            };
            WorkerCompletion::Failed {
                reason: failure_reason,
                output_text: partial_output,
                audit_trace,
                usage,
            }
        }
        Ok(ExecOutcome::Cancelled {
            partial_output,
            usage,
            ..
        }) => WorkerCompletion::Cancelled {
            output_text: partial_output,
            usage,
        },
        Ok(ExecOutcome::TimedOut {
            timeout_secs: _,
            partial_output,
            usage,
        }) => WorkerCompletion::Failed {
            reason: TaskFailureReason::TimedOut,
            output_text: partial_output,
            audit_trace: None,
            usage,
        },
        Err(err) => WorkerCompletion::Failed {
            reason: TaskFailureReason::ExecutionFailed {
                error: err.to_string(),
            },
            output_text: None,
            audit_trace: None,
            usage: None,
        },
    };

    client
        .complete_worker_task(problem_id, task_id, &completion)
        .await?;
    tracing::info!(task = %task_id.0, elapsed_ms = turn_started.elapsed().as_millis() as u64, "reported worker task completion");
    Ok(())
}

async fn report_cancelled_best_effort(
    client: &ControlPlaneClient,
    problem_id: &ProblemId,
    task_id: &TaskId,
    output_text: Option<String>,
) {
    if let Err(err) = client
        .complete_worker_task(
            problem_id,
            task_id,
            &WorkerCompletion::Cancelled {
                output_text,
                usage: None,
            },
        )
        .await
    {
        tracing::debug!(
            problem = %problem_id.0,
            task = %task_id.0,
            error = %err,
            "best-effort Cancelled confirmation returned error"
        );
    }
}
