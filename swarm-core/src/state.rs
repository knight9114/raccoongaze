use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    config::primitives::{FsAccessMode, ModelId},
    protocol::{MessageId, NodeId, ProblemId, TaskId},
};

// ------------------------------------------------------------------------
//  Problem States
// ------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProblemAggregate {
    pub id: ProblemId,
    pub target_node_id: NodeId,
    pub revision: u64,

    pub status: ProblemStatus,
    pub planner: PlannerStatus,

    pub turns_used: u64,
    pub turn_limit: u64,
    pub max_parallel_workers: u64,

    /// Coalesces task outcomes and user messages while Planner is Running, Suspended, or Failed.
    pub inbox: Vec<PlannerInboxItem>,
    pub tasks: BTreeMap<TaskId, TaskRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ProblemStatus {
    Active,
    Suspended { message_id: MessageId },
    Finished { message_id: MessageId },
    Failed { reason: ProblemFailureReason },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum ProblemFailureReason {
    MaxTurnsExceeded,
    PlannerStalled,
    PlannerExecutionFailed { error: String },
    CancelledByUser,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "planner_status", rename_all = "snake_case")]
pub enum PlannerStatus {
    Idle,
    WakePending,
    Running {
        turn: u64,
        in_flight_inbox: Vec<PlannerInboxItem>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PlannerInboxItem {
    ProblemSubmitted,
    UserMessage { message_id: MessageId },
    TaskOutcome { task_id: TaskId },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProposedTask {
    pub id: TaskId,
    pub role: String,
    pub model: ModelId,
    pub requested_fs_access: FsAccessMode,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlannerTurnOutcome {
    Continue { new_tasks: Vec<ProposedTask> },
    Suspend { message_id: MessageId },
    Finish { message_id: MessageId },
}

// ------------------------------------------------------------------------
//  Task States
// ------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskRecord {
    pub id: TaskId,
    pub role: String,
    pub model: ModelId,
    pub requested_fs_access: FsAccessMode,
    pub created_on_turn: u64,
    pub state: TaskState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum TaskState {
    AuditingProposal,
    Queued,
    Dispatched,
    Running,
    Cancelling,
    Completed,
    Denied { reason: TaskDenialReason },
    Failed { reason: TaskFailureReason },
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TaskDenialReason {
    PreAuditDenied { reason: String },
    PolicyConfigRejected { error: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TaskFailureReason {
    RuntimeAuditKilled { reason: String },
    AuditorErrorFailClosed { error: String },
    TimedOut,
    ExecutionFailed { error: String },
}

// ------------------------------------------------------------------------
//  Events
// ------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProblemEvent {
    PlannerClaimedTurn {
        /// Latest resolved `max_parallel_workers` from `EffectivePlannerConfig`.
        effective_max_parallel_workers: u64,
    },
    PlannerTurnFinished {
        turn: u64,
        non_blocking_messages: Vec<MessageId>,
        cancel_tasks: Vec<TaskId>,
        outcome: PlannerTurnOutcome,
        audit_proposed_tasks: bool,
    },
    PlannerTurnFailed {
        turn: u64,
        error: String,
    },
    TaskProposalApproved {
        task_id: TaskId,
    },
    TaskProposalDenied {
        task_id: TaskId,
        reason: TaskDenialReason,
    },
    WorkerStarted {
        task_id: TaskId,
    },
    WorkerCompleted {
        task_id: TaskId,
    },
    WorkerFailed {
        task_id: TaskId,
        reason: TaskFailureReason,
    },
    WorkerCancelled {
        task_id: TaskId,
    },
    UserMessageReceived {
        message_id: MessageId,
        /// Latest resolved `max_planner_turns` from `AdminPolicy`; added to `turn_limit`
        /// only when resuming with an exhausted turn budget (`turns_used >= turn_limit`).
        turn_refill_amount: u64,
    },
    UserCancelledProblem,
    UserCancelledTask {
        task_id: TaskId,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Effect {
    WakePlanner {
        problem_id: ProblemId,
        target_node_id: NodeId,
        revision: u64,
    },
    DeliverPlannerBatch {
        problem_id: ProblemId,
        turn: u64,
        items: Vec<PlannerInboxItem>,
    },
    AuditTaskProposal {
        problem_id: ProblemId,
        task_id: TaskId,
        target_node_id: NodeId,
    },
    DispatchWorker {
        problem_id: ProblemId,
        task_id: TaskId,
        target_node_id: NodeId,
    },
    KillWorker {
        problem_id: ProblemId,
        task_id: TaskId,
        target_node_id: NodeId,
        reason: String,
    },
    NotifyUserMessage {
        problem_id: ProblemId,
        message_id: MessageId,
        blocking: bool,
    },
    NotifyProblemStatusChanged {
        problem_id: ProblemId,
        status: ProblemStatus,
    },
    KillPlanner {
        problem_id: ProblemId,
        target_node_id: NodeId,
        reason: String,
    },
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum TransitionError {
    #[error("planner cannot claim a turn while in state {0:?}")]
    PlannerNotWakePending(PlannerStatus),

    #[error("planner turn completion received while planner is not running")]
    PlannerNotRunning,

    #[error("cannot claim planner turn while problem is not active")]
    ProblemNotActive,

    #[error("duplicate task id '{0}'")]
    DuplicateTaskId(TaskId),

    #[error("unknown task id '{0}'")]
    UnknownTaskId(TaskId),

    #[error("invalid transition for task '{task_id}' from state {state:?}")]
    InvalidTaskTransition { task_id: TaskId, state: TaskState },

    #[error("stale planner turn {got} (currently running turn {expected})")]
    StalePlannerTurn { expected: u64, got: u64 },
}

impl ProblemAggregate {
    pub fn new(
        id: ProblemId,
        target_node_id: NodeId,
        initial_turn_limit: u64,
        max_parallel_workers: u64,
    ) -> (Self, Vec<Effect>) {
        let agg = Self {
            id: id.clone(),
            target_node_id: target_node_id.clone(),
            revision: 0,
            status: ProblemStatus::Active,
            planner: PlannerStatus::WakePending,
            turns_used: 0,
            turn_limit: initial_turn_limit,
            max_parallel_workers,
            inbox: vec![PlannerInboxItem::ProblemSubmitted],
            tasks: BTreeMap::new(),
        };

        let effects = vec![Effect::WakePlanner {
            problem_id: id,
            target_node_id,
            revision: 0,
        }];

        (agg, effects)
    }

    /// Derived active worker slot count (`Dispatched`, `Running`, and `Cancelling`
    /// all hold a sandbox slot until the host confirms process exit).
    pub fn active_worker_count(&self) -> u64 {
        self.tasks
            .values()
            .filter(|t| {
                matches!(
                    t.state,
                    TaskState::Dispatched | TaskState::Running | TaskState::Cancelling
                )
            })
            .count() as u64
    }

    pub fn has_pending_or_active_tasks(&self) -> bool {
        self.tasks.values().any(|t| {
            matches!(
                t.state,
                TaskState::AuditingProposal
                    | TaskState::Queued
                    | TaskState::Dispatched
                    | TaskState::Running
                    | TaskState::Cancelling
            )
        })
    }

    pub fn apply(&mut self, event: ProblemEvent) -> Result<Vec<Effect>, TransitionError> {
        let mut effects = Vec::new();
        let mut mutated = true;

        match event {
            ProblemEvent::PlannerClaimedTurn {
                effective_max_parallel_workers,
            } => {
                if !matches!(self.status, ProblemStatus::Active) {
                    return Err(TransitionError::ProblemNotActive);
                }
                if !matches!(self.planner, PlannerStatus::WakePending) {
                    return Err(TransitionError::PlannerNotWakePending(self.planner.clone()));
                }

                self.max_parallel_workers = effective_max_parallel_workers;
                self.turns_used += 1;
                let turn = self.turns_used;
                let batch = std::mem::take(&mut self.inbox);

                self.planner = PlannerStatus::Running {
                    turn,
                    in_flight_inbox: batch.clone(),
                };

                effects.push(Effect::DeliverPlannerBatch {
                    problem_id: self.id.clone(),
                    turn,
                    items: batch,
                });
            }

            ProblemEvent::PlannerTurnFinished {
                turn,
                non_blocking_messages,
                cancel_tasks,
                outcome,
                audit_proposed_tasks,
            } => {
                let active_turn = match &self.planner {
                    PlannerStatus::Running { turn, .. } => *turn,
                    _ => return Err(TransitionError::PlannerNotRunning),
                };
                if turn != active_turn {
                    return Err(TransitionError::StalePlannerTurn {
                        expected: active_turn,
                        got: turn,
                    });
                }

                // Pre-validate all task references before mutating state so errors stay atomic.
                if let PlannerTurnOutcome::Continue { ref new_tasks } = outcome {
                    let mut batch_ids = std::collections::BTreeSet::new();
                    for proposed in new_tasks {
                        if self.tasks.contains_key(&proposed.id) || !batch_ids.insert(&proposed.id)
                        {
                            return Err(TransitionError::DuplicateTaskId(proposed.id.clone()));
                        }
                    }
                }
                for task_id in &cancel_tasks {
                    if !self.tasks.contains_key(task_id) {
                        return Err(TransitionError::UnknownTaskId(task_id.clone()));
                    }
                }

                self.planner = PlannerStatus::Idle;

                for msg_id in non_blocking_messages {
                    effects.push(Effect::NotifyUserMessage {
                        problem_id: self.id.clone(),
                        message_id: msg_id,
                        blocking: false,
                    });
                }

                for task_id in cancel_tasks {
                    self.request_task_cancel(&task_id, "cancelled by planner", &mut effects)?;
                }

                match outcome {
                    PlannerTurnOutcome::Continue { new_tasks } => {
                        for proposed in new_tasks {
                            let initial_state = if audit_proposed_tasks {
                                TaskState::AuditingProposal
                            } else {
                                TaskState::Queued
                            };

                            if audit_proposed_tasks {
                                effects.push(Effect::AuditTaskProposal {
                                    problem_id: self.id.clone(),
                                    task_id: proposed.id.clone(),
                                    target_node_id: self.target_node_id.clone(),
                                });
                            }

                            self.tasks.insert(
                                proposed.id.clone(),
                                TaskRecord {
                                    id: proposed.id,
                                    role: proposed.role,
                                    model: proposed.model,
                                    requested_fs_access: proposed.requested_fs_access,
                                    created_on_turn: turn,
                                    state: initial_state,
                                },
                            );
                        }

                        self.dispatch_queued_tasks(&mut effects);

                        // Prevent silent deadlock if planner returned no work and nothing is running.
                        if self.inbox.is_empty() && !self.has_pending_or_active_tasks() {
                            self.set_status(
                                ProblemStatus::Failed {
                                    reason: ProblemFailureReason::PlannerStalled,
                                },
                                &mut effects,
                            );
                        } else {
                            self.maybe_wake_planner(&mut effects);
                        }
                    }

                    PlannerTurnOutcome::Suspend { message_id } => {
                        effects.push(Effect::NotifyUserMessage {
                            problem_id: self.id.clone(),
                            message_id: message_id.clone(),
                            blocking: true,
                        });
                        self.set_status(ProblemStatus::Suspended { message_id }, &mut effects);
                        // Running workers continue; results buffer in `self.inbox` until resume.
                        self.dispatch_queued_tasks(&mut effects);
                    }

                    PlannerTurnOutcome::Finish { message_id } => {
                        effects.push(Effect::NotifyUserMessage {
                            problem_id: self.id.clone(),
                            message_id: message_id.clone(),
                            blocking: false,
                        });
                        self.cancel_all_non_terminal_tasks(
                            "problem finished by planner",
                            &mut effects,
                        );
                        self.set_status(ProblemStatus::Finished { message_id }, &mut effects);
                    }
                }
            }

            ProblemEvent::PlannerTurnFailed { turn, error } => {
                match &self.planner {
                    PlannerStatus::Running {
                        turn: active_turn, ..
                    } if *active_turn != turn => {
                        return Err(TransitionError::StalePlannerTurn {
                            expected: *active_turn,
                            got: turn,
                        });
                    }
                    PlannerStatus::Running { .. } => {}
                    _ => return Err(TransitionError::PlannerNotRunning),
                }

                let PlannerStatus::Running {
                    in_flight_inbox: in_flight,
                    ..
                } = std::mem::replace(&mut self.planner, PlannerStatus::Idle)
                else {
                    return Err(TransitionError::PlannerNotRunning);
                };

                // Preserve unread batch ahead of any events that arrived during the failed turn.
                let newer = std::mem::take(&mut self.inbox);
                self.inbox = in_flight;
                self.inbox.extend(newer);

                self.set_status(
                    ProblemStatus::Failed {
                        reason: ProblemFailureReason::PlannerExecutionFailed { error },
                    },
                    &mut effects,
                );
            }

            ProblemEvent::TaskProposalApproved { task_id } => {
                let task = self
                    .tasks
                    .get_mut(&task_id)
                    .ok_or_else(|| TransitionError::UnknownTaskId(task_id.clone()))?;

                match task.state {
                    TaskState::AuditingProposal => {
                        task.state = TaskState::Queued;
                        self.dispatch_queued_tasks(&mut effects);
                    }
                    // Idempotent (task may have already dispatched/run/completed) or raced with cancellation
                    TaskState::Queued
                    | TaskState::Dispatched
                    | TaskState::Running
                    | TaskState::Cancelling
                    | TaskState::Completed
                    | TaskState::Cancelled => mutated = false,
                    _ => {
                        return Err(TransitionError::InvalidTaskTransition {
                            task_id,
                            state: task.state.clone(),
                        });
                    }
                }
            }

            ProblemEvent::TaskProposalDenied { task_id, reason } => {
                let task = self
                    .tasks
                    .get_mut(&task_id)
                    .ok_or_else(|| TransitionError::UnknownTaskId(task_id.clone()))?;

                match task.state {
                    TaskState::AuditingProposal | TaskState::Queued | TaskState::Dispatched => {
                        task.state = TaskState::Denied { reason };
                        self.push_task_outcome_if_open(task_id);
                        self.dispatch_queued_tasks(&mut effects);
                        self.maybe_wake_planner(&mut effects);
                    }
                    TaskState::Denied { .. } | TaskState::Cancelled => mutated = false,
                    _ => {
                        return Err(TransitionError::InvalidTaskTransition {
                            task_id,
                            state: task.state.clone(),
                        });
                    }
                }
            }

            ProblemEvent::WorkerStarted { task_id } => {
                let task = self
                    .tasks
                    .get_mut(&task_id)
                    .ok_or_else(|| TransitionError::UnknownTaskId(task_id.clone()))?;

                match task.state {
                    TaskState::Dispatched => task.state = TaskState::Running,
                    TaskState::Running | TaskState::Cancelling => mutated = false,
                    _ => {
                        return Err(TransitionError::InvalidTaskTransition {
                            task_id,
                            state: task.state.clone(),
                        });
                    }
                }
            }

            ProblemEvent::WorkerCompleted { task_id } => {
                let task = self
                    .tasks
                    .get_mut(&task_id)
                    .ok_or_else(|| TransitionError::UnknownTaskId(task_id.clone()))?;

                match task.state {
                    TaskState::Dispatched | TaskState::Running | TaskState::Cancelling => {
                        task.state = TaskState::Completed;
                        self.push_task_outcome_if_open(task_id);
                        self.dispatch_queued_tasks(&mut effects);
                        self.maybe_wake_planner(&mut effects);
                    }
                    TaskState::Completed | TaskState::Cancelled => mutated = false,
                    _ => {
                        return Err(TransitionError::InvalidTaskTransition {
                            task_id,
                            state: task.state.clone(),
                        });
                    }
                }
            }

            ProblemEvent::WorkerFailed { task_id, reason } => {
                let task = self
                    .tasks
                    .get_mut(&task_id)
                    .ok_or_else(|| TransitionError::UnknownTaskId(task_id.clone()))?;

                match task.state {
                    TaskState::Dispatched | TaskState::Running | TaskState::Cancelling => {
                        task.state = TaskState::Failed { reason };
                        self.push_task_outcome_if_open(task_id);
                        self.dispatch_queued_tasks(&mut effects);
                        self.maybe_wake_planner(&mut effects);
                    }
                    TaskState::Failed { .. } | TaskState::Cancelled => mutated = false,
                    _ => {
                        return Err(TransitionError::InvalidTaskTransition {
                            task_id,
                            state: task.state.clone(),
                        });
                    }
                }
            }

            ProblemEvent::WorkerCancelled { task_id } => {
                let task = self
                    .tasks
                    .get_mut(&task_id)
                    .ok_or_else(|| TransitionError::UnknownTaskId(task_id.clone()))?;

                match task.state {
                    TaskState::Cancelling | TaskState::Dispatched | TaskState::Running => {
                        task.state = TaskState::Cancelled;
                        self.push_task_outcome_if_open(task_id);
                        self.dispatch_queued_tasks(&mut effects);
                        self.maybe_wake_planner(&mut effects);
                    }
                    TaskState::Cancelled | TaskState::Completed | TaskState::Failed { .. } => {
                        mutated = false;
                    }
                    _ => {
                        return Err(TransitionError::InvalidTaskTransition {
                            task_id,
                            state: task.state.clone(),
                        });
                    }
                }
            }

            ProblemEvent::UserMessageReceived {
                message_id,
                turn_refill_amount,
            } => {
                self.inbox
                    .push(PlannerInboxItem::UserMessage { message_id });

                if self.turns_used >= self.turn_limit {
                    self.turn_limit = self.turn_limit.saturating_add(turn_refill_amount);
                }

                if !matches!(self.status, ProblemStatus::Active) {
                    self.set_status(ProblemStatus::Active, &mut effects);
                }

                self.dispatch_queued_tasks(&mut effects);
                self.maybe_wake_planner(&mut effects);
            }

            ProblemEvent::UserCancelledProblem => {
                if matches!(
                    self.status,
                    ProblemStatus::Finished { .. }
                        | ProblemStatus::Failed {
                            reason: ProblemFailureReason::CancelledByUser
                        }
                ) {
                    mutated = false;
                } else {
                    self.cancel_all_non_terminal_tasks("problem cancelled by user", &mut effects);
                    match std::mem::replace(&mut self.planner, PlannerStatus::Idle) {
                        PlannerStatus::Running {
                            in_flight_inbox, ..
                        } => {
                            let newer = std::mem::take(&mut self.inbox);
                            self.inbox = in_flight_inbox;
                            self.inbox.extend(newer);
                            effects.push(Effect::KillPlanner {
                                problem_id: self.id.clone(),
                                target_node_id: self.target_node_id.clone(),
                                reason: "problem cancelled by user".to_string(),
                            });
                        }
                        PlannerStatus::WakePending => {
                            effects.push(Effect::KillPlanner {
                                problem_id: self.id.clone(),
                                target_node_id: self.target_node_id.clone(),
                                reason: "problem cancelled by user".to_string(),
                            });
                        }
                        PlannerStatus::Idle => {}
                    }
                    self.set_status(
                        ProblemStatus::Failed {
                            reason: ProblemFailureReason::CancelledByUser,
                        },
                        &mut effects,
                    );
                }
            }

            ProblemEvent::UserCancelledTask { task_id } => {
                let prev_state = self
                    .tasks
                    .get(&task_id)
                    .ok_or_else(|| TransitionError::UnknownTaskId(task_id.clone()))?
                    .state
                    .clone();

                match prev_state {
                    TaskState::AuditingProposal
                    | TaskState::Queued
                    | TaskState::Dispatched
                    | TaskState::Running => {
                        self.request_task_cancel(&task_id, "cancelled by user", &mut effects)?;
                        if matches!(prev_state, TaskState::AuditingProposal | TaskState::Queued) {
                            self.push_task_outcome_if_open(task_id);
                            self.dispatch_queued_tasks(&mut effects);
                            self.maybe_wake_planner(&mut effects);
                        }
                    }
                    TaskState::Cancelling
                    | TaskState::Completed
                    | TaskState::Denied { .. }
                    | TaskState::Failed { .. }
                    | TaskState::Cancelled => {
                        mutated = false;
                    }
                }
            }
        }

        if mutated {
            self.revision += 1;
            // Stamp the updated revision onto any WakePlanner effect emitted in this step.
            for eff in &mut effects {
                if let Effect::WakePlanner { revision, .. } = eff {
                    *revision = self.revision;
                }
            }
        }

        Ok(effects)
    }

    fn set_status(&mut self, next: ProblemStatus, effects: &mut Vec<Effect>) {
        if self.status != next {
            self.status = next.clone();
            effects.push(Effect::NotifyProblemStatusChanged {
                problem_id: self.id.clone(),
                status: next,
            });
        }
    }

    fn maybe_wake_planner(&mut self, effects: &mut Vec<Effect>) {
        if !matches!(self.status, ProblemStatus::Active)
            || !matches!(self.planner, PlannerStatus::Idle)
            || self.inbox.is_empty()
        {
            return;
        }

        if self.turns_used >= self.turn_limit {
            self.set_status(
                ProblemStatus::Failed {
                    reason: ProblemFailureReason::MaxTurnsExceeded,
                },
                effects,
            );
            return;
        }

        self.planner = PlannerStatus::WakePending;
        effects.push(Effect::WakePlanner {
            problem_id: self.id.clone(),
            target_node_id: self.target_node_id.clone(),
            revision: self.revision, // Updated to post-increment revision before returning
        });
    }

    fn dispatch_queued_tasks(&mut self, effects: &mut Vec<Effect>) {
        if !matches!(
            self.status,
            ProblemStatus::Active | ProblemStatus::Suspended { .. }
        ) {
            return;
        }

        let mut active = self.active_worker_count();
        if active >= self.max_parallel_workers {
            return;
        }

        let mut queued: Vec<(u64, TaskId)> = self
            .tasks
            .values()
            .filter(|t| matches!(t.state, TaskState::Queued))
            .map(|t| (t.created_on_turn, t.id.clone()))
            .collect();
        queued.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

        for (_, task_id) in queued {
            if active >= self.max_parallel_workers {
                break;
            }
            if let Some(task) = self.tasks.get_mut(&task_id) {
                task.state = TaskState::Dispatched;
                active += 1;
                effects.push(Effect::DispatchWorker {
                    problem_id: self.id.clone(),
                    task_id,
                    target_node_id: self.target_node_id.clone(),
                });
            }
        }
    }

    fn request_task_cancel(
        &mut self,
        task_id: &TaskId,
        reason: &str,
        effects: &mut Vec<Effect>,
    ) -> Result<(), TransitionError> {
        let task = self
            .tasks
            .get_mut(task_id)
            .ok_or_else(|| TransitionError::UnknownTaskId(task_id.clone()))?;

        match task.state {
            TaskState::AuditingProposal | TaskState::Queued => {
                task.state = TaskState::Cancelled;
            }
            TaskState::Dispatched | TaskState::Running => {
                task.state = TaskState::Cancelling;
                effects.push(Effect::KillWorker {
                    problem_id: self.id.clone(),
                    task_id: task_id.clone(),
                    target_node_id: self.target_node_id.clone(),
                    reason: reason.to_string(),
                });
            }
            // Already cancelling or terminal -> benign race, no-op.
            TaskState::Cancelling
            | TaskState::Completed
            | TaskState::Denied { .. }
            | TaskState::Failed { .. }
            | TaskState::Cancelled => {}
        }

        Ok(())
    }

    fn cancel_all_non_terminal_tasks(&mut self, reason: &str, effects: &mut Vec<Effect>) {
        for task in self.tasks.values_mut() {
            match task.state {
                TaskState::AuditingProposal | TaskState::Queued => {
                    task.state = TaskState::Cancelled;
                }
                TaskState::Dispatched | TaskState::Running => {
                    task.state = TaskState::Cancelling;
                    effects.push(Effect::KillWorker {
                        problem_id: self.id.clone(),
                        task_id: task.id.clone(),
                        target_node_id: self.target_node_id.clone(),
                        reason: reason.to_string(),
                    });
                }
                TaskState::Cancelling
                | TaskState::Completed
                | TaskState::Denied { .. }
                | TaskState::Failed { .. }
                | TaskState::Cancelled => {}
            }
        }
    }

    fn push_task_outcome_if_open(&mut self, task_id: TaskId) {
        if !matches!(
            self.status,
            ProblemStatus::Finished { .. }
                | ProblemStatus::Failed {
                    reason: ProblemFailureReason::CancelledByUser
                }
        ) {
            self.inbox.push(PlannerInboxItem::TaskOutcome { task_id });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn new_problem(turn_limit: u64, max_workers: u64) -> ProblemAggregate {
        let (agg, effects) = ProblemAggregate::new(
            ProblemId("prob-1".into()),
            NodeId("analyst@workstation-01".into()),
            turn_limit,
            max_workers,
        );
        assert!(matches!(
            effects.as_slice(),
            [Effect::WakePlanner { revision: 0, .. }]
        ));
        agg
    }

    fn proposed(id: &str) -> ProposedTask {
        ProposedTask {
            id: TaskId(id.into()),
            role: "software engineer".into(),
            model: ModelId("claude-opus".into()),
            requested_fs_access: FsAccessMode::ReadWrite,
        }
    }

    #[test]
    fn per_task_wake_coalesces_results_and_supports_early_cancellation() {
        let mut p = new_problem(10, 2);

        // Turn 1 claims initial submission and proposes 3 tasks (max parallel = 2)
        p.apply(ProblemEvent::PlannerClaimedTurn {
            effective_max_parallel_workers: 2,
        })
        .unwrap();

        let eff = p
            .apply(ProblemEvent::PlannerTurnFinished {
                turn: 1,
                non_blocking_messages: vec![],
                cancel_tasks: vec![],
                outcome: PlannerTurnOutcome::Continue {
                    new_tasks: vec![proposed("t1"), proposed("t2"), proposed("t3")],
                },
                audit_proposed_tasks: true,
            })
            .unwrap();
        assert_eq!(eff.len(), 3); // 3 AuditTaskProposal effects

        // Approve all 3 -> only t1 and t2 dispatch; t3 stays Queued
        p.apply(ProblemEvent::TaskProposalApproved {
            task_id: TaskId("t1".into()),
        })
        .unwrap();
        p.apply(ProblemEvent::TaskProposalApproved {
            task_id: TaskId("t2".into()),
        })
        .unwrap();
        let eff = p
            .apply(ProblemEvent::TaskProposalApproved {
                task_id: TaskId("t3".into()),
            })
            .unwrap();
        assert!(eff.is_empty());
        assert_eq!(p.active_worker_count(), 2);
        assert_eq!(p.tasks[&TaskId("t3".into())].state, TaskState::Queued);

        // t1 fails fast -> immediately wakes planner AND dispatches t3 into freed slot
        let eff = p
            .apply(ProblemEvent::WorkerFailed {
                task_id: TaskId("t1".into()),
                reason: TaskFailureReason::RuntimeAuditKilled {
                    reason: "rm -rf blocked".into(),
                },
            })
            .unwrap();
        assert!(
            eff.iter()
                .any(|e| matches!(e, Effect::DispatchWorker { task_id, .. } if task_id.0 == "t3"))
        );
        assert!(eff.iter().any(|e| matches!(e, Effect::WakePlanner { .. })));

        // Planner claims turn 2 (gets t1 failure)
        let eff = p
            .apply(ProblemEvent::PlannerClaimedTurn {
                effective_max_parallel_workers: 2,
            })
            .unwrap();
        assert!(matches!(
            eff.as_slice(),
            [Effect::DeliverPlannerBatch { turn: 2, items, .. }]
                if items == &vec![PlannerInboxItem::TaskOutcome { task_id: TaskId("t1".into()) }]
        ));

        // While Planner is running turn 2, t2 finishes AND user sends a message -> both coalesce!
        let eff = p
            .apply(ProblemEvent::WorkerCompleted {
                task_id: TaskId("t2".into()),
            })
            .unwrap();
        assert!(eff.is_empty()); // Planner is already Running

        let eff = p
            .apply(ProblemEvent::UserMessageReceived {
                message_id: MessageId("m-user-1".into()),
                turn_refill_amount: 10,
            })
            .unwrap();
        assert!(eff.is_empty());
        assert_eq!(p.inbox.len(), 2);

        // Turn 2 finishes and cancels t3 -> emits KillWorker(t3) AND immediately wakes turn 3
        // because inbox has the 2 coalesced items!
        let eff = p
            .apply(ProblemEvent::PlannerTurnFinished {
                turn: 2,
                non_blocking_messages: vec![],
                cancel_tasks: vec![TaskId("t3".into())],
                outcome: PlannerTurnOutcome::Continue { new_tasks: vec![] },
                audit_proposed_tasks: true,
            })
            .unwrap();
        assert!(
            eff.iter()
                .any(|e| matches!(e, Effect::KillWorker { task_id, .. } if task_id.0 == "t3"))
        );
        assert!(eff.iter().any(|e| matches!(e, Effect::WakePlanner { .. })));

        // Turn 3 claims both coalesced items at once
        let eff = p
            .apply(ProblemEvent::PlannerClaimedTurn {
                effective_max_parallel_workers: 2,
            })
            .unwrap();
        assert!(matches!(
            eff.as_slice(),
            [Effect::DeliverPlannerBatch { turn: 3, items, .. }] if items.len() == 2
        ));
    }

    #[test]
    fn max_turns_refills_on_user_resume_and_preserves_pending_task_results() {
        let mut p = new_problem(1, 2); // Only 1 turn allowed initially

        p.apply(ProblemEvent::PlannerClaimedTurn {
            effective_max_parallel_workers: 2,
        })
        .unwrap();
        p.apply(ProblemEvent::PlannerTurnFinished {
            turn: 1,
            non_blocking_messages: vec![],
            cancel_tasks: vec![],
            outcome: PlannerTurnOutcome::Continue {
                new_tasks: vec![proposed("t1")],
            },
            audit_proposed_tasks: false,
        })
        .unwrap();

        // Worker completes after turn 1 -> trying to wake turn 2 hits MaxTurnsExceeded
        let eff = p
            .apply(ProblemEvent::WorkerCompleted {
                task_id: TaskId("t1".into()),
            })
            .unwrap();
        assert_eq!(
            p.status,
            ProblemStatus::Failed {
                reason: ProblemFailureReason::MaxTurnsExceeded
            }
        );
        assert!(eff.iter().any(|e| matches!(
            e,
            Effect::NotifyProblemStatusChanged {
                status: ProblemStatus::Failed {
                    reason: ProblemFailureReason::MaxTurnsExceeded
                },
                ..
            }
        )));

        // User sends a message -> refills turn_limit by latest policy value (e.g. 5),
        // reactivates problem, and delivers BOTH t1's result and the user message!
        let eff = p
            .apply(ProblemEvent::UserMessageReceived {
                message_id: MessageId("m-continue".into()),
                turn_refill_amount: 5,
            })
            .unwrap();
        assert_eq!(p.status, ProblemStatus::Active);
        assert_eq!(p.turn_limit, 6);
        assert!(eff.iter().any(|e| matches!(e, Effect::WakePlanner { .. })));
        assert_eq!(p.inbox.len(), 2);
    }

    #[test]
    fn suspended_problem_buffers_worker_results_until_user_replies() {
        let mut p = new_problem(10, 2);

        p.apply(ProblemEvent::PlannerClaimedTurn {
            effective_max_parallel_workers: 2,
        })
        .unwrap();
        p.apply(ProblemEvent::PlannerTurnFinished {
            turn: 1,
            non_blocking_messages: vec![],
            cancel_tasks: vec![],
            outcome: PlannerTurnOutcome::Continue {
                new_tasks: vec![proposed("t1"), proposed("t2")],
            },
            audit_proposed_tasks: false,
        })
        .unwrap();

        // t1 finishes -> planner wakes and asks a blocking question while t2 is still running
        p.apply(ProblemEvent::WorkerCompleted {
            task_id: TaskId("t1".into()),
        })
        .unwrap();
        p.apply(ProblemEvent::PlannerClaimedTurn {
            effective_max_parallel_workers: 2,
        })
        .unwrap();
        p.apply(ProblemEvent::PlannerTurnFinished {
            turn: 2,
            non_blocking_messages: vec![],
            cancel_tasks: vec![],
            outcome: PlannerTurnOutcome::Suspend {
                message_id: MessageId("m-q1".into()),
            },
            audit_proposed_tasks: false,
        })
        .unwrap();

        // t2 finishes while Suspended -> buffered in inbox, does NOT wake planner
        let eff = p
            .apply(ProblemEvent::WorkerCompleted {
                task_id: TaskId("t2".into()),
            })
            .unwrap();
        assert!(eff.is_empty());
        assert_eq!(p.planner, PlannerStatus::Idle);
        assert_eq!(p.inbox.len(), 1);

        // User replies -> wakes planner without inflating turn_limit (turns_used < turn_limit)
        let eff = p
            .apply(ProblemEvent::UserMessageReceived {
                message_id: MessageId("m-a1".into()),
                turn_refill_amount: 10,
            })
            .unwrap();
        assert_eq!(p.turn_limit, 10);
        assert!(eff.iter().any(|e| matches!(e, Effect::WakePlanner { .. })));
        assert_eq!(p.inbox.len(), 2);
    }

    #[test]
    fn finishing_problem_kills_remaining_workers_and_planner_crash_preserves_inbox() {
        let mut p = new_problem(10, 2);
        p.apply(ProblemEvent::PlannerClaimedTurn {
            effective_max_parallel_workers: 2,
        })
        .unwrap();

        // Simulate planner sandbox crash on turn 1 -> ProblemSubmitted preserved in inbox
        p.apply(ProblemEvent::PlannerTurnFailed {
            turn: 1,
            error: "bwrap OOM".into(),
        })
        .unwrap();
        assert!(matches!(
            p.status,
            ProblemStatus::Failed {
                reason: ProblemFailureReason::PlannerExecutionFailed { .. }
            }
        ));
        assert_eq!(p.inbox, vec![PlannerInboxItem::ProblemSubmitted]);

        // Resume via user message, spawn t1 + t2, finish on turn 2 while t2 is still running
        p.apply(ProblemEvent::UserMessageReceived {
            message_id: MessageId("retry".into()),
            turn_refill_amount: 10,
        })
        .unwrap();
        p.apply(ProblemEvent::PlannerClaimedTurn {
            effective_max_parallel_workers: 2,
        })
        .unwrap();
        p.apply(ProblemEvent::PlannerTurnFinished {
            turn: 2,
            non_blocking_messages: vec![],
            cancel_tasks: vec![],
            outcome: PlannerTurnOutcome::Continue {
                new_tasks: vec![proposed("t1"), proposed("t2")],
            },
            audit_proposed_tasks: false,
        })
        .unwrap();
        p.apply(ProblemEvent::WorkerCompleted {
            task_id: TaskId("t1".into()),
        })
        .unwrap();
        p.apply(ProblemEvent::PlannerClaimedTurn {
            effective_max_parallel_workers: 2,
        })
        .unwrap();

        let eff = p
            .apply(ProblemEvent::PlannerTurnFinished {
                turn: 3,
                non_blocking_messages: vec![],
                cancel_tasks: vec![],
                outcome: PlannerTurnOutcome::Finish {
                    message_id: MessageId("done".into()),
                },
                audit_proposed_tasks: false,
            })
            .unwrap();
        assert!(
            eff.iter()
                .any(|e| matches!(e, Effect::KillWorker { task_id, .. } if task_id.0 == "t2"))
        );
        assert_eq!(p.tasks[&TaskId("t2".into())].state, TaskState::Cancelling);
    }
}
