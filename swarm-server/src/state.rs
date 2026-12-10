use tokio::sync::{broadcast, watch};

use swarm_store::{OutboxEnvelope, SwarmStore};

/// In-process fan-out for committed `outbox_events`.
/// Durability and ordering live in SQLite; this channel wakes live SSE/UI subscribers.
#[derive(Clone)]
pub struct EventHub {
    tx: broadcast::Sender<OutboxEnvelope>,
}

impl EventHub {
    pub fn new(capacity: usize) -> Self {
        let (tx, _) = broadcast::channel(capacity.max(1));
        Self { tx }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<OutboxEnvelope> {
        self.tx.subscribe()
    }

    pub fn publish(&self, envelope: OutboxEnvelope) {
        // Ignore SendError when zero nodes or browsers are currently subscribed.
        let _ = self.tx.send(envelope);
    }

    pub fn publish_all(&self, envelopes: impl IntoIterator<Item = OutboxEnvelope>) {
        for env in envelopes {
            self.publish(env);
        }
    }
}

#[derive(Clone)]
pub struct AppState<S> {
    pub store: S,
    pub hub: EventHub,
    /// Signals long-lived SSE streams to close promptly during graceful shutdown.
    pub shutdown: watch::Receiver<bool>,
}

impl<S: SwarmStore + Clone + 'static> AppState<S> {
    pub fn new(store: S, broadcast_capacity: usize) -> (Self, watch::Sender<bool>) {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let state = Self {
            store,
            hub: EventHub::new(broadcast_capacity),
            shutdown: shutdown_rx,
        };
        (state, shutdown_tx)
    }
}
