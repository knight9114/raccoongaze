use std::time::Instant;

use tokio::sync::oneshot;
use uuid::Uuid;

use swarm_core::{
    config::{
        host::HostSecrets,
        primitives::{AgentRole, FsAccessMode, HarnessKind},
    },
    protocol::{PlannerOutput, ProblemId, TokenUsage},
};

use crate::{
    client::ControlPlaneClient,
    errors::AgentError,
    exec::{
        ExecOutcome, SandboxRunParams, ShellFilterAmbiguousPolicy, read_only_guard_hook,
        run_sandboxed_harness,
    },
    prompts::{
        parse_planner_output, planner_output_schema, planner_system_prompt, planner_turn_prompt,
    },
};

/// Handles `SseEvent::WakePlanner`: claims the next turn atomically, runs the Planner
/// harness inside a ReadOnly sandbox, and posts either `complete_planner_turn` or `fail_planner_turn`.
pub async fn run_planner_turn(
    client: &ControlPlaneClient,
    secrets: &HostSecrets,
    problem_id: &ProblemId,
    mut kill_rx: Option<oneshot::Receiver<String>>,
) -> Result<(), AgentError> {
    if let Some(rx) = &mut kill_rx
        && let Ok(reason) = rx.try_recv()
    {
        tracing::info!(problem = %problem_id.0, %reason, "planner wake cancelled before claim");
        return Ok(());
    }

    let Some(claimed) = client.claim_planner_turn(problem_id).await? else {
        tracing::debug!(problem = %problem_id.0, "planner turn already claimed or not wake_pending");
        return Ok(());
    };

    let turn = claimed.turn_number;
    let cfg = &claimed.effective_config;
    let turn_started = Instant::now();
    tracing::info!(
        problem = %problem_id.0,
        turn,
        model = %cfg.model().0,
        timeout_secs = cfg.turn_timeout_secs(),
        inbox_items = claimed.inbox_batch.len(),
        "starting planner turn"
    );

    let home_rel = std::path::PathBuf::from(&problem_id.0).join("planner");
    // Stored outside the bind-mounted `planner/` directory so sandboxed code cannot symlink it.
    let session_marker = cfg
        .sandbox()
        .scratch_dir
        .join("sessions")
        .join(&problem_id.0)
        .join("planner.initialized");
    let harness_tag = format!("{:?}", cfg.harness().kind);
    let resuming_session = turn > 1
        && tokio::fs::read_to_string(&session_marker)
            .await
            .ok()
            .is_some_and(|s| s.trim() == harness_tag);

    let ctx = match client
        .get_planner_turn_context(problem_id, turn, !resuming_session)
        .await
    {
        Ok(c) => c,
        Err(err) => {
            let _ = report_planner_failure(
                client,
                problem_id,
                turn,
                format!("failed to fetch planner turn context: {err}"),
                None,
            )
            .await;
            return Err(err);
        }
    };

    let capabilities = cfg.capabilities();
    let sys_prompt = planner_system_prompt(&capabilities, cfg.available_worker_models());
    let turn_prompt = planner_turn_prompt(&ctx, &claimed, resuming_session);
    let schema = planner_output_schema();
    let run_id = format!("plan-{}-t{turn}-{}", problem_id.0, Uuid::now_v7());
    let tool_audit_hook = (cfg.harness().kind == HarnessKind::Codex).then(|| {
        read_only_guard_hook(
            !cfg.sandbox().mcp_servers.is_empty(),
            true,
            ShellFilterAmbiguousPolicy::AuditOrAllow,
        )
    });

    let exec_result = run_sandboxed_harness(
        SandboxRunParams {
            run_id: &run_id,
            username: &cfg.provenance().username,
            role: AgentRole::Planner,
            model: cfg.model(),
            max_context_size: cfg.max_context_size(),
            upstream: cfg.upstream(),
            harness: cfg.harness(),
            sandbox: cfg.sandbox(),
            secrets,
            problem_dir: cfg.problem_dir(),
            problem_access: FsAccessMode::ReadOnly,
            preserved_home_rel: Some(&home_rel),
            session_id: Some(&problem_id.0),
            resume_session: resuming_session,
            output_schema: Some(&schema),
            planner_capabilities: Some(&capabilities),
            system_prompt: Some(&sys_prompt),
            prompt: &turn_prompt,
            timeout_secs: cfg.turn_timeout_secs(),
        },
        kill_rx,
        tool_audit_hook,
    )
    .await;

    let (planner_output, usage): (Result<PlannerOutput, String>, Option<TokenUsage>) =
        match exec_result {
            Ok(ExecOutcome::Completed {
                exit_code: Some(0),
                result: Some(res),
                stderr_tail,
                usage,
            }) => (
                parse_planner_output(&res).map_err(|e| format!("{e}; stderr: {stderr_tail}")),
                usage,
            ),
            Ok(ExecOutcome::Completed {
                exit_code,
                result,
                stderr_tail,
                usage,
            }) => {
                let mut parts = vec![format!("planner exited ({exit_code:?})")];
                if let Some(res) = &result
                    && !res.text.trim().is_empty()
                {
                    parts.push(format!("output: {}", res.text.trim()));
                }
                if !stderr_tail.trim().is_empty() {
                    parts.push(format!("stderr: {}", stderr_tail.trim()));
                }
                (Err(parts.join("; ")), usage)
            }
            Ok(ExecOutcome::TimedOut {
                timeout_secs,
                usage,
                ..
            }) => (
                Err(format!("planner timed out after {timeout_secs}s")),
                usage,
            ),
            Ok(
                ExecOutcome::Cancelled { reason, usage, .. }
                | ExecOutcome::AbortedByToolHook { reason, usage, .. },
            ) => (Err(format!("planner aborted: {reason}")), usage),
            Err(err) => (Err(format!("planner sandbox spawn failed: {err}")), None),
        };

    match planner_output {
        Ok(output) => {
            if let Err(err) = client
                .complete_planner_turn(problem_id, turn, &output, usage)
                .await
            {
                match &err {
                    AgentError::ServerStatus { status, .. }
                        if *status == reqwest::StatusCode::CONFLICT =>
                    {
                        tracing::info!(
                            problem = %problem_id.0,
                            turn,
                            elapsed_ms = turn_started.elapsed().as_millis() as u64,
                            error = %err,
                            "planner turn superseded or cancelled before completion"
                        );
                        return Ok(());
                    }
                    AgentError::ServerStatus { status, .. } if status.is_client_error() => {
                        tracing::warn!(
                            problem = %problem_id.0,
                            turn,
                            elapsed_ms = turn_started.elapsed().as_millis() as u64,
                            error = %err,
                            "server rejected planner output; failing turn"
                        );
                        report_planner_failure(
                            client,
                            problem_id,
                            turn,
                            format!("invalid planner output: {err}"),
                            usage,
                        )
                        .await?;
                        return Ok(());
                    }
                    _ => return Err(err),
                }
            }
            if !resuming_session {
                if let Some(parent) = session_marker.parent() {
                    let _ = tokio::fs::create_dir_all(parent).await;
                }
                let _ = tokio::fs::write(&session_marker, b"1").await;
            }
            tracing::info!(
                problem = %problem_id.0,
                turn,
                input_tokens = usage.map(|u| u.input_tokens).unwrap_or(0),
                output_tokens = usage.map(|u| u.output_tokens).unwrap_or(0),
                elapsed_ms = turn_started.elapsed().as_millis() as u64,
                "completed planner turn"
            );
        }
        Err(err_msg) => {
            tracing::warn!(
                problem = %problem_id.0,
                turn,
                elapsed_ms = turn_started.elapsed().as_millis() as u64,
                error = %err_msg,
                "planner turn failed"
            );
            report_planner_failure(client, problem_id, turn, err_msg, usage).await?;
        }
    }

    Ok(())
}

async fn report_planner_failure(
    client: &ControlPlaneClient,
    problem_id: &ProblemId,
    turn: u64,
    error: String,
    usage: Option<TokenUsage>,
) -> Result<(), AgentError> {
    match client
        .fail_planner_turn(problem_id, turn, error, usage)
        .await
    {
        Ok(_) => Ok(()),
        Err(AgentError::ServerStatus { status, .. }) if status == reqwest::StatusCode::CONFLICT => {
            tracing::info!(
                problem = %problem_id.0,
                turn,
                "planner failure superseded by cancellation or state change"
            );
            Ok(())
        }
        Err(err) => Err(err),
    }
}
