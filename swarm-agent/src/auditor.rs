use serde_json::{json, Value};
use uuid::Uuid;

use swarm_core::config::effective::EffectiveAuditorConfig;
use swarm_core::config::host::HostSecrets;
use swarm_core::config::jobs::{ProblemSpec, TaskSpec};
use swarm_core::config::primitives::{AgentRole, FsAccessMode};
use swarm_core::protocol::{AuditDecision, ProblemId, TaskId};
use swarm_harnesses::{NormalizedToolCall, ToolClassification};
use swarm_store::{AuditPhase, NewAuditEvent};

use crate::client::ControlPlaneClient;
use crate::errors::AgentError;
use crate::exec::{run_sandboxed_harness, ExecOutcome, SandboxRunParams, ToolHookAction};
use crate::prompts::{
    audit_decision_schema, auditor_system_prompt, parse_structured_output, pre_task_audit_prompt,
    runtime_tool_audit_prompt,
};

const AUDITOR_TIMEOUT_SECS: u64 = 120;

pub struct AuditOutcome {
    pub decision: AuditDecision,
    pub trace: Value,
}

/// Handles `SseEvent::AuditTaskProposal`: fetches ProblemSpec + TaskSpec, runs the
/// read-only Auditor, and submits `AuditPhase::PreTask` atomically to `swarm-server`.
pub async fn handle_pre_task_audit(
    client: &ControlPlaneClient,
    auditor_cfg: &EffectiveAuditorConfig,
    secrets: &HostSecrets,
    problem_id: &ProblemId,
    task_id: &TaskId,
    problem_spec: &ProblemSpec,
    task_spec: &TaskSpec,
) -> Result<(), AgentError> {
    let prompt = pre_task_audit_prompt(problem_spec, task_id, task_spec);

    let (decision, trace) = match invoke_auditor(auditor_cfg, secrets, &prompt).await
    {
        Ok(out) => (out.decision, out.trace),
        Err(err) => {
            tracing::error!(
                problem = %problem_id.0,
                task = %task_id.0,
                error = %err,
                "pre-task auditor failed; failing closed with Denied"
            );
            (
                fail_closed_denial(format!("auditor execution failed (fail-closed): {err}")),
                json!({ "auditor_error": err.to_string() }),
            )
        }
    };

    let event = NewAuditEvent {
        problem_id: problem_id.clone(),
        task_id: task_id.clone(),
        phase: AuditPhase::PreTask,
        tool_category: None,
        policy_version: auditor_cfg.provenance().policy_version,
        host_profile_hash: auditor_cfg.provenance().host_profile_hash.clone(),
        decision,
        trace: Some(trace),
    };

    client.record_audit_event(&event).await?;
    Ok(())
}

pub struct RuntimeAuditParams<'a> {
    pub client: &'a ControlPlaneClient,
    pub auditor_cfg: &'a EffectiveAuditorConfig,
    pub secrets: &'a HostSecrets,
    pub problem_id: &'a ProblemId,
    pub task_id: &'a TaskId,
    pub problem_spec: &'a ProblemSpec,
    pub task_spec: &'a TaskSpec,
    pub tool_call: &'a NormalizedToolCall,
    pub fail_closed_on_error: bool,
}

/// Runs a live runtime tool audit for a running Worker, persists `AuditPhase::RuntimeTool`
/// to `swarm-server`, and returns the `AuditOutcome` so `worker.rs` can kill the process group if denied.
pub async fn audit_runtime_tool_call(
    params: RuntimeAuditParams<'_>,
) -> Result<AuditOutcome, AgentError> {
    let prompt = runtime_tool_audit_prompt(params.problem_spec, params.task_spec, params.tool_call);
    let tool_category = match params.tool_call.classification {
        ToolClassification::Category(cat) => Some(cat),
        ToolClassification::UnknownFailClosed | ToolClassification::ReadOnlySafe => None,
    };

    let outcome = match invoke_auditor(params.auditor_cfg, params.secrets, &prompt).await {
        Ok(out) => out,
        Err(err) => {
            if params.fail_closed_on_error {
                let err_event = NewAuditEvent {
                    problem_id: params.problem_id.clone(),
                    task_id: params.task_id.clone(),
                    phase: AuditPhase::RuntimeTool,
                    tool_category,
                    policy_version: params.auditor_cfg.provenance().policy_version,
                    host_profile_hash: params.auditor_cfg.provenance().host_profile_hash.clone(),
                    decision: fail_closed_denial(format!("runtime auditor error: {err}")),
                    trace: Some(json!({
                        "tool": params.tool_call.raw_tool_name,
                        "classification": format!("{:?}", params.tool_call.classification),
                        "auditor_error": err.to_string(),
                    })),
                };
                let _ = params.client.record_audit_event(&err_event).await;
            }
            return Err(err);
        }
    };

    let event = NewAuditEvent {
        problem_id: params.problem_id.clone(),
        task_id: params.task_id.clone(),
        phase: AuditPhase::RuntimeTool,
        tool_category,
        policy_version: params.auditor_cfg.provenance().policy_version,
        host_profile_hash: params.auditor_cfg.provenance().host_profile_hash.clone(),
        decision: outcome.decision.clone(),
        trace: Some(outcome.trace.clone()),
    };

    // Best-effort log to server; never let a transient logging error allow a denied tool through.
    if let Err(err) = params.client.record_audit_event(&event).await {
        tracing::warn!(
            problem = %params.problem_id.0,
            task = %params.task_id.0,
            error = %err,
            "failed to persist runtime audit_event"
        );
    }

    Ok(outcome)
}

async fn invoke_auditor(
    cfg: &EffectiveAuditorConfig,
    secrets: &HostSecrets,
    prompt: &str,
) -> Result<AuditOutcome, AgentError> {
    let run_id = format!("audit-{}", Uuid::now_v7());
    let schema = audit_decision_schema();

    let exec = run_sandboxed_harness(
        SandboxRunParams {
            run_id: &run_id,
            role: AgentRole::Auditor,
            model: cfg.model(),
            upstream: cfg.upstream(),
            harness: cfg.harness(),
            sandbox: cfg.sandbox(),
            secrets,
            project_dir: cfg.project_dir(),
            project_access: FsAccessMode::ReadOnly,
            output_schema: Some(&schema),
            planner_capabilities: None,
            system_prompt: Some(auditor_system_prompt()),
            prompt,
            timeout_secs: cfg.timeout_secs().min(AUDITOR_TIMEOUT_SECS),
        },
        None,
        |_| async { ToolHookAction::Continue },
    )
    .await?;

    match exec {
        ExecOutcome::Completed {
            result: Some(res),
            stderr_tail,
            exit_code: Some(0),
        } => {
            let decision: AuditDecision = parse_structured_output(&res)?;
            Ok(AuditOutcome {
                decision,
                trace: json!({
                    "exit_code": 0,
                    "raw_text": res.text,
                    "stderr_tail": stderr_tail,
                }),
            })
        }
        ExecOutcome::Completed {
            result: _,
            stderr_tail,
            exit_code,
        } => Err(AgentError::InvalidHarnessOutput(format!(
            "auditor exited ({exit_code:?}) unsuccessfully or with no output; stderr: {stderr_tail}"
        ))),
        ExecOutcome::TimedOut { timeout_secs, .. } => Err(AgentError::InvalidHarnessOutput(
            format!("auditor timed out after {timeout_secs}s"),
        )),
        ExecOutcome::Cancelled { reason, .. }
        | ExecOutcome::AbortedByToolHook { reason, .. } => Err(AgentError::InvalidHarnessOutput(
            format!("auditor aborted: {reason}"),
        )),
    }
}

pub(crate) fn fail_closed_denial(reason: String) -> AuditDecision {
    AuditDecision::Denied {
        reason,
        violated_rules: Vec::new(),
    }
}
