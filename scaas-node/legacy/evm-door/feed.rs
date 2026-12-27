// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// Superseded by the durable EVM doors (NODE-GW-0011); not built. The in-memory feed of `POST /v1/op` and `POST /v1/ua-metatx`: an
// accepted item went into an mpsc channel of 256 (`GwChain::tx`, made in `main.rs` for the chain's first lane) and was lost when
// the node stopped before its broadcast.

// ---- gateway.rs

async fn enqueue(c: &GwChain, w: Work, status: &str) -> Reply {
    // try_send: lane đứng (cầu dao mở, R55) ⇒ kênh đầy ⇒ 503 ngay, không treo request.
    if let Err(e) = c.tx.try_send(w) {
        let why = if matches!(e, mpsc::error::TrySendError::Full(_)) {
            "submit busy"
        } else {
            "submit stopped"
        };
        return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({"error": why})));
    }
    (StatusCode::ACCEPTED, Json(json!({"status": status})))
}

/// The guard (the same one the lane runs again): a refusal is the client's 400 before any simulation, never a 202; then the
/// simulation; G2: the typed digest computed here keeps one intent sent twice from being two outer transactions.
///
/// Fable recheck 5 R5-4: a refusal (4xx) read while a failover endpoint answered is no verdict: 503, the client retries.
async fn relay(c: &GwChain, w: Work) -> Reply {
    let mark = c.chain.failover_answers();
    let r = relay_checked(c, w).await;
    if r.0.is_client_error() && c.chain.failover_answers() != mark {
        return unavailable(crate::adapters::evm::failover_answer(
            r.1["error"].as_str().unwrap_or_default(),
        ));
    }
    r
}

async fn relay_checked(c: &GwChain, mut w: Work) -> Reply {
    if let Err(e) = c.guard.check(&c.chain, &w).await {
        return match SimError::from(e) {
            SimError::Revert(r) => bad(r),
            t => sim_reply(t),
        };
    }
    // group 3f (spec §11.1): a PQZ debit's verdict, rebuilt as on the lane (which reuses it), before the simulation; round 3t: a
    // `PQZ_FEE_MISMATCH` is the job's own (422 here), though the lane keeps such a job queued (a decrease may restore the word)
    if let Err(e) = c.guard.pqz_fill(&c.chain, &mut w).await {
        return fill_reply(e);
    }
    if let Err(e) = c.chain.simulate(w.to, w.data.clone()).await {
        return sim_reply(e);
    }
    if let Err(e) = crate::guard::fill_digest(&c.chain, &mut w).await {
        return sim_reply(e);
    }
    enqueue(c, w, "queued").await
}

// ---- submit.rs

pub async fn run(mut s: Submitter, mut rx: mpsc::Receiver<Work>, poll: Duration) {
    loop {
        s.sample().await;
        // Cầu dao mở: job ExternalPull nằm yên `queued`, việc gateway đợi trong kênh (đầy ⇒ gateway trả 503).
        let accepting = s.accepting();
        if accepting {
            s.drain_retry().await;
            s.poll_outbox().await;
            while s.room() {
                let Ok(w) = rx.try_recv() else { break };
                s.submit(w).await;
            }
        }
        // NODE-LANE-0024: a full lane takes no gateway work either (it waits in the channel)
        let accepting = accepting && s.room();
        s.track().await;
        tokio::select! {
            _ = tokio::time::sleep(poll) => {}
            Some(w) = rx.recv(), if accepting => s.submit(w).await,
        }
    }
}
