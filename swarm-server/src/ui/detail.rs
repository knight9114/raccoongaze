#[page("/problems/:id")]
pub async fn problem_detail(cx: &Cx, id: String) -> topcoat::Result<View> {
    let state = topcoat::context::context::<AppState<SqliteStore>>(cx).clone();
    let problem_id = ProblemId(id);

    Ok(live! {
        // 1. First emit ALWAYS renders initial HTML immediately over HTTP.
        let snapshot = state.store.get_problem_view(&problem_id).await?;
        emit!(render_problem_workspace(cx, &snapshot)?);

        // 2. Only hold a long-lived subscription once Topcoat's WebSocket is connected.
        if topcoat::runtime::connected(cx) {
            let mut rx = state.hub.subscribe();
            let mut shutdown = state.shutdown.clone();

            loop {
                tokio::select! {
                    _ = shutdown.changed() => break,
                    Ok(env) = rx.recv() => {
                        let relevant = matches!(
                            &env.event,
                            SseEvent::ProblemUpdated { problem_id: pid, .. } if pid == &problem_id
                        ) || matches!(&env.event, SseEvent::PolicyUpdated { .. });

                        if relevant {
                            let updated = state.store.get_problem_view(&problem_id).await?;
                            emit!(render_problem_workspace(cx, &updated)?);
                        }
                    }
                }
            }
        }
    })
}
