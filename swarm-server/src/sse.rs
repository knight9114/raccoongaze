use std::{convert::Infallible, time::Duration};

use async_stream::stream;
use axum::{
    Extension,
    extract::{Path, Query, State},
    http::{HeaderMap, HeaderValue},
    response::{
        IntoResponse, Response,
        sse::{Event, KeepAlive, Sse},
    },
};
use serde::Deserialize;
use tokio::sync::broadcast::error::RecvError;

use swarm_core::protocol::{NodeId, SseEvent};
use swarm_store::{OutboxEnvelope, SwarmStore};

use crate::{
    errors::ApiError,
    state::AppState,
    tls::{AuthenticatedClient, ensure_node_owner},
};

const REPLAY_PAGE_SIZE: i64 = 500;

#[derive(Deserialize)]
pub struct SseQuery {
    /// Optional fallback for curl/debug clients; standard clients send `Last-Event-ID`.
    pub last_event_id: Option<i64>,
    #[serde(default)]
    pub include_problem_updates: Option<bool>,
}

pub async fn node_events_sse<S: SwarmStore + Clone + 'static>(
    State(state): State<AppState<S>>,
    Extension(client): Extension<AuthenticatedClient>,
    Path(node_id): Path<NodeId>,
    Query(query): Query<SseQuery>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    if node_id.0.trim().is_empty() {
        return Err(ApiError::BadRequest("node_id must not be empty".into()));
    }
    ensure_node_owner(&state.store, &client, &node_id).await?;
    let client_for_stream = client.clone();

    // 1. Parse Last-Event-ID header (standard SSE reconnect), fallback to query param, default 0.
    let initial_last_seq = headers
        .get("last-event-id")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<i64>().ok())
        .or(query.last_event_id)
        .unwrap_or(0)
        .max(0);

    // 2. Subscribe to broadcast BEFORE querying SQLite so no commit is missed in the gap.
    let mut rx = state.hub.subscribe();
    let mut shutdown = state.shutdown.clone();
    let store = state.store.clone();

    let event_stream = stream! {
        let mut high_water = initial_last_seq;
        let mut needs_replay = true;

        loop {
            if needs_replay {
                loop {
                    if *shutdown.borrow_and_update() {
                        return;
                    }
                    match store
                        .outbox_since_for_node(&node_id, high_water, REPLAY_PAGE_SIZE, query.include_problem_updates.unwrap_or(true))
                        .await
                    {
                        Ok(page) => {
                            let count = page.len() as i64;
                            for env in page {
                                if env.seq <= high_water {
                                    continue;
                                }
                                // Always advance cursor so an unserializable row cannot spin forever.
                                high_water = env.seq;
                                if matches!(env.event, SseEvent::PolicyUpdated { .. })
                                    && (crate::tls::ensure_user_allowed(&store, &client_for_stream)
                                        .await
                                        .is_err()
                                        || ensure_node_owner(&store, &client_for_stream, &node_id)
                                            .await
                                            .is_err())
                                {
                                    tracing::warn!(
                                        node = %node_id,
                                        user = %client_for_stream.email,
                                        "closing SSE stream after policy revoked user access"
                                    );
                                    return;
                                }
                                if let Some(sse_ev) = to_axum_event(&env) {
                                    yield Ok::<Event, Infallible>(sse_ev);
                                }
                            }
                            if count < REPLAY_PAGE_SIZE {
                                needs_replay = false;
                                break;
                            }
                        }
                        Err(err) => {
                            tracing::error!(
                                node = %node_id,
                                error = %err,
                                "SSE outbox replay failed"
                            );
                            return;
                        }
                    }
                }
            }

            if *shutdown.borrow_and_update() {
                break;
            }

            tokio::select! {
                res = shutdown.changed() => {
                    if res.is_err() || *shutdown.borrow_and_update() {
                        break;
                    }
                }
                recv = rx.recv() => {
                    match recv {
                        Ok(env) => {
                            let target_matches = env
                                .target_node_id
                                .as_ref()
                                .is_none_or(|t| t == &node_id);
                            if env.seq <= high_water
                                || !target_matches
                                || !is_targeted_to_node(&query, &env.event, &node_id)
                            {
                                continue;
                            }
                            needs_replay = true;
                        }
                        Err(RecvError::Lagged(skipped)) => {
                            tracing::warn!(
                                node = %node_id,
                                skipped,
                                high_water,
                                "SSE subscriber lagged; replaying gap from SQLite outbox"
                            );
                            needs_replay = true;
                        }
                        Err(RecvError::Closed) => break,
                    }
                }
            }
        }
    };

    let sse = Sse::new(event_stream).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("keep-alive"),
    );

    let mut resp = sse.into_response();
    resp.headers_mut()
        .insert("x-accel-buffering", HeaderValue::from_static("no"));
    resp.headers_mut()
        .insert("cache-control", HeaderValue::from_static("no-cache"));
    Ok(resp)
}

fn is_targeted_to_node(query: &SseQuery, event: &SseEvent, node_id: &NodeId) -> bool {
    match event {
        SseEvent::PolicyUpdated { .. } => true,
        SseEvent::ProblemUpdated { .. } => query.include_problem_updates.unwrap_or(true),
        SseEvent::WakePlanner { target_node_id, .. }
        | SseEvent::AuditTaskProposal { target_node_id, .. }
        | SseEvent::DispatchWorker { target_node_id, .. }
        | SseEvent::KillPlanner { target_node_id, .. }
        | SseEvent::KillWorker { target_node_id, .. } => target_node_id == node_id,
    }
}

fn event_name(event: &SseEvent) -> &'static str {
    match event {
        SseEvent::PolicyUpdated { .. } => "policy_updated",
        SseEvent::WakePlanner { .. } => "wake_planner",
        SseEvent::AuditTaskProposal { .. } => "audit_task_proposal",
        SseEvent::DispatchWorker { .. } => "dispatch_worker",
        SseEvent::KillWorker { .. } => "kill_worker",
        SseEvent::ProblemUpdated { .. } => "problem_updated",
        SseEvent::KillPlanner { .. } => "kill_planner",
    }
}

fn to_axum_event(env: &OutboxEnvelope) -> Option<Event> {
    match Event::default()
        .id(env.seq.to_string())
        .event(event_name(&env.event))
        .json_data(&env.event)
    {
        Ok(ev) => Some(ev),
        Err(err) => {
            tracing::error!(seq = env.seq, error = %err, "failed to serialize SSE outbox event");
            None
        }
    }
}
