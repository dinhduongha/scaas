# Operations: SLOs, metrics, alerts, traces, logs, FinOps, capacity

How a node is observed and measured. Everything here is a **recommendation to node operators**
([NODE-OPS-0015](#NODE-OPS-0015)); default numbers are proposed with their reasons and approved as defaults
([NODE-OPS-0016](#NODE-OPS-0016)). Market-neutral: amounts in neutral units; "reporting currency" means the deployment's
own. Status: the metrics marked BUILT exist; everything else **SPECIFIED**. Incident runbooks, RACI and DR are in
[runbooks.md](runbooks.md).

**Contents**

1. [Scope](#1-scope)
   - 1.1 [Severities](#11-severities)
2. [SLOs](#2-slos)
3. [Health](#health)
4. [Metrics](#metrics)
5. [Ops watch](#5-ops-watch)
6. [Integrity](#6-integrity)
7. [Denylist](#denylist)
8. [Alerts](#alerts)
9. [Traces](#9-traces)
10. [Logs](#logs)
11. [FinOps](#finops)
12. [Capacity](#capacity)
13. [Post-quantum Zether chains](#13-post-quantum-zether-chains)
14. [Operator notes, branch `ua-mtx-merge`](#operator-notes)
15. [Container bundle](#container-bundle)

## 1. Scope

<a id="scope"></a><a id="NODE-OPS-0015"></a>**NODE-OPS-0015** — **Operators are independent; operations rules are
recommendations.** The smart contracts themselves are the API services that run the business; the node is
infrastructure anyone can run to reach them (submit, index, relay). Each operator sets its own acceptance, fee,
sponsorship, denylist, gossip and peer policy, and its own SLOs, alerting and monitoring (relayer abuse control is the
operator's business); nothing here binds another operator or the network. Protocol guarantees — contract rules, subject
signatures, nonces, expiry — hold on chain whatever any operator does; a refusing or slow operator costs liveness only,
countered by other operators or self-submission. The `scaas/ops` bundle and every default are recommendations, not
obligations; SLOs are internal objectives, with no SLA or credits. The one on-chain cap a relayer may want for abuse is
a sponsor budget ([sponsorship.md#budgets](sponsorship.md#budgets)).

In scope: SLIs/SLOs per component with error budgets; metric names and labels; alert rules, severities, routing;
dashboards; trace scope; structured logs and their personal-data rules; FinOps measurement and the monthly report;
capacity limits. Non-goals:

- High availability for one (company, chain) ([README.md#limitations](README.md#limitations)). DR is restore, not
  failover.
- Automatic lane refill from a treasury ("auto-refill", PLANNED); runway alerts replace it in v1.
- A price oracle in the node. FinOps conversion uses an operator-supplied price file.
- Contractual SLAs or service credits: every target is an internal objective of whoever runs a node.
- Telemetry from the console app. The app sends nothing; W3B-05 is a release benchmark.
- Multi-leg composition-drift series; leg backing ([NODE-OPS-0008](#NODE-OPS-0008)) covers the loss case.

### 1.1 Severities

<a id="severities"></a><a id="NODE-OPS-0005"></a>**NODE-OPS-0005** — **Three severities**; P1 = exactly the `scaas-p1`
group of the rule file ([alerts](#alerts)). Pages that do not mean "integrity or outage" train people to ignore pages.

| Sev | Meaning | Routing | Acknowledge within | Why |
|---|---|---|---|---|
| **P1** | Integrity at risk (journal, nonce, feed, audit, reserve) or service stops within the hour | page 24/7, on-call of the accountable role ([runbooks.md#raci](runbooks.md#raci)) | 15 min | the incident clock starts at T+0; loss in a reaction window = cap rate × 15 min |
| **P2** | Degraded, or a security-relevant change to verify the same day | page in business hours, ticket otherwise | 4 h | one working half-day; nothing here loses data while waiting |
| **P3** | Trend, budget or hygiene | ticket | next business day | |

## 2. SLOs

<a id="slos"></a><a id="NODE-OPS-0004"></a>**NODE-OPS-0004** — **SLOs, alerts and dashboards are evaluated outside the
node, by whoever runs it**: Prometheus + Alertmanager on infrastructure that is neither the node's host nor the ERP's,
plus an external dead-man's switch fed by an always-firing `Watchdog`. The node exports raw series only. The
recommended rule file, Alertmanager example, dashboards and watch scripts ship in `scaas/ops/`; operators adopt, change
or replace them. (Monitoring on the monitored host is switched off by whoever owns that host.) Customer-run nodes are
monitored by the customer.

<a id="NODE-OPS-0016"></a>**NODE-OPS-0016** — **The default numbers below are approved as defaults.** Each is an
operator-tunable recommendation; changing one never changes a ruling's reasoning.

Telemetry targets W3B-01 … W3B-06:

| Id | Indicator | Definition | Target | On breach | Status |
|---|---|---|---|---|---|
| W3B-01 | Meta-tx success rate | intents finalized (incl. `landed_elsewhere`) ÷ intents broadcast, 30 d | ≥ 99.5 % | fail over RPC, check lane balances, page operator | metric inputs **BUILT** (`scaas_relay_jobs{state}`); SLO **SPECIFIED** |
| W3B-02 | Simulation zero-revert | broadcast transactions that reverted for a reason simulation would have caught ÷ broadcast; lost races (`consumed`) excluded | **0.00 %** (any occurrence is an incident); guard: revert rate ≤ 0.5 % per 7 d including races (an alert figure, the operator's to set: lost races are normal where senders use several nodes and open no breaker, [NODE-OPS-0006](#NODE-OPS-0006)) | stop the chain's new work (breaker), investigate contract/simulation drift | gate **BUILT**; metric **SPECIFIED** |
| W3B-03 | Gas budget adherence | gas spent ÷ approved budget per lane and window | ≤ 100 % (warn 90 %) | breaker `gas_budget` stops new work; notify finance owner | **BUILT** |
| W3B-04 | Finality latency | broadcast → final range delivered, p95 | ≤ chain hard finality + 60 s (Gnosis ≤ 240 s + 60 s; SCaaS testnet ≤ 15 s) | alert; check RPC quorum and indexer lag | lag gauge **BUILT** (`scaas_indexer_lag_blocks`); histogram **SPECIFIED** |
| W3B-05 | Zether proof latency | client proof time + on-chain verification | to be set after measurement on target devices | optimize prover/verifier | **SPECIFIED** as a release benchmark |
| W3B-06 | Relayer fee spread | fees earned − gas paid, per chain per month | may be negative (fee = 0 B2B) | monthly OPEX review | **SPECIFIED** ([finops](#finops)) |

Additional operational SLOs: jobs final without manual intervention ≥ 99.5 %/month; outer-nonce gap age = 0 for 99.9 %
of the time; signed-but-orphaned transactions = 0.

<a id="NODE-OPS-0006"></a>**NODE-OPS-0006** — **W3B as the node measures it.** Each job counts once, at its first terminal
transition, in `scaas_job_terminal_total{chain,outcome}`, `outcome ∈ mined, consumed, reverted, expired_after_sign,
dead_before_sign, cancelled`; a late `mined → reverted` adds `scaas_job_late_revert_total{chain}` instead of a second
count. **W3B-01** = (`mined` + `consumed`) ÷ (`mined` + `consumed` + `reverted` + `expired_after_sign`): `consumed` is
good (landed elsewhere, or the subject chose another intent). **W3B-02**: each reverted receipt of ours is `race`
(the consumption read shows the subject nonce consumed) or `other`; target `other` = 0, each one a P2; **≥ 3 `other`
in 15 min on a chain (three rules out one bad payload; 15 min = one reaction window) opens a chain-level breaker
`revert_streak`**, persisted in `breaker_latch (chain_key, breaker, opened_at, reason)` in the transaction that
records the third revert, re-read at start, cleared only by `breaker/reset` (audited). It stops new work only
(NODE-GEN-0009). **W3B-05** is a release benchmark (prover time on reference devices + verifier gas tests). **W3B-06**
is a monthly report figure. The node knows `mined` at once; a mined job that never finalizes is a finality violation
([NODE-OPS-0012](#NODE-OPS-0012)); W3B-01 over-reports by the paged, ~0 violation rate.

Component SLOs (recommended internal objectives; window 30 days rolling unless stated; "budget" = allowed bad fraction
of the window):

| Component | SLI (series) | Target | Reason | Budget / 30 d |
|---|---|---|---|---|
| Gateway acceptance | p99 of `scaas_http_request_seconds{listener="gateway",route="/v1/metatx"}`; non-5xx share | p99 ≤ 300 ms; ≥ 99.9 % | accept does no RPC (one store transaction + auth) | 43 min |
| Job API acceptance | p99 of `…{listener="api",route="/v1/jobs",method="POST"}` (≤ 50 items); non-5xx share | p99 ≤ 1 s; ≥ 99.9 % | 50 JCS hashes + one transaction; an ERP cron worker waits | 43 min |
| Queueing | p95 of `scaas_job_stage_seconds{stage="queue"}` while no breaker/pause | ≤ 5 s | poll 1 s × a few rounds; a 1 h p95 absorbs one 15 s restart hold | — |
| Submit → mined | p95 of `stage="include"` per chain | latency table below | a few blocks per family | — |
| W3B-01 success | [NODE-OPS-0006](#NODE-OPS-0006) ratio | ≥ 99.5 % | W3B table | 0.5 % of jobs |
| W3B-02 zero revert | `scaas_submit_reverted_total{class="other"}` | 0 | each P2, streak ⇒ breaker | 0 |
| Revert incl. races | all reverts ÷ broadcasts, 7 d | ≤ 0.5 % | guard | — |
| Consumed rate, private profile | `consumed` ÷ signed-terminal, 1 d | ≤ 1 % | on `restricted` scope only the subject can race us | — |
| W3B-03 gas budget | breaker `gas_budget` open minutes | ≤ 100 % (warn 90 %) | breaker (BUILT) | — |
| Indexer progress | `time() − scaas_indexer_last_progress_timestamp_seconds` | ≤ `scaas:indexer_stall_seconds` per chain: 60 s on depth/instant chains, 2 × the final-head step on `tag` chains (Celo ≈ 800 s) | empty ranges are written whenever the final head moves | 7 h 12 min |
| Indexer lag | `scaas_indexer_lag_blocks` | ≤ `max_index_lag` (100) | readiness | — |
| Finality lag | `time() − scaas_final_head_block_time_seconds` | ≤ hard finality + 60 s | W3B-04 rule applied to the head | — |
| W3B-04 | p95 of `stage="broadcast_final"` | latency table below | W3B table | — |
| Feed to clients | `scaas_feed_last_poll_seconds` per namespace with live jobs | ≤ 180 s for 99 % | ERP clients poll every 60 s, ~10 s while live | 7 h 12 min |
| Mesh propagation | p95 of `scaas_mesh_propagation_seconds` | gossip ≤ 1 s, bus ≤ 3 s | ≪ the 7 s exclusivity window | — |
| Gossip health | `scaas_gossip_mesh_peers{topic_kind="intent"}` per chain | ≥ `mesh_n_low` (4) for 99 % | gossip numbers | 7 h 12 min |
| Store | p99 of `scaas_store_tx_seconds{kind="journal"}`; fencing lost; commit unknown | ≤ 50 ms; 0; 0 | NVMe fsync ≈ 1–2 ms, PG/MySQL one RTT (≤ 1 ms LAN) | — |
| Backups | `time() − scaas_backup_last_success_timestamp_seconds` | ≤ 3 × interval | RPO is the interval | — |
| Node and app | `scaas_node_ready`; blackbox `probe_success` of the app `/` + `/config.json` | ≥ 99.5 % | an operator console, not a payment path | 3 h 36 min |

Latency targets per family and profile: `include` = first broadcast → mined (p95). `broadcast_final` (p95) = hard
finality + 60 s for depth/tag families, `include` + 30 s for instant families (one indexer poll plus a range write).

| Chain class | Block / finality | `include` | `broadcast_final` | Reason |
|---|---|---|---|---|
| EVM private (SCaaS testnet, formerly 9000; Clique, 1 signer) | ~5 s, depth 1 | 15 s | 15 s | 3 blocks |
| EVM public (Gnosis) | 5 s, `finalized` ~160–240 s | 30 s | 300 s | 6 blocks; 240 s + 60 s |
| EVM L2 (Celo, `tag` until `l1_batch`) | 1 s, L1 finality ~13–20 min | 10 s | 1 260 s | 20 min + 60 s |
| Hedera | 3–5 s record files, instant | 15 s | 45 s | 3 record files |
| Cosmos / Soroban (Stellar, Pi) | ~5–6 s, instant | 20 s | 50 s | 3 blocks/ledgers |
| Sui / Aptos | ~0.5–1 s, instant | 5 s | 35 s | |
| GRAM | ~5 s masterchain, message chains | 60 s | 90 s | jetton transfers span several messages |
| Solana | 0.4 s slots, `finalized` ~12.8 s | 10 s | 75 s | confirmed + 60 s margin |

A chain stays out of `active` until 7 days of measurements exist ([runbooks.md#production-gates](runbooks.md#production-gates));
the measured p95 + 20 % then replaces the default row for that chain.

Error-budget policy:

- Burn-rate alerts (multi-window): **fast** 14.4× over 1 h and 5 min ⇒ P1; **slow** 6× over 6 h and 30 min ⇒ P2;
  **trend** 1× over 3 d ⇒ P3. Minimum volume: 20 signed-terminal jobs in the long window.
- Budget exhausted: only fixes ship to that node until it recovers (risk-reducing changes — pause, breaker, lane
  retirement — always allowed). One incident consuming > 25 % of a budget ⇒ post-mortem with a regression test.

## <a id="health"></a>3. Health

<a id="health"></a><a id="admin-listener"></a><a id="NODE-OPS-0001"></a>**NODE-OPS-0001** — **`/readyz` and `/metrics` are
served on the admin port**, separate from the public gateway (`[modules] admin_bind`, default `127.0.0.1:9108`; or the
optional `metrics_bind`, [NODE-OPS-0003](#NODE-OPS-0003)). The node has `/readyz` even without a gateway.

- `GET /healthz` — the process is alive.
- `GET /readyz` — answered at once from a **cached state** that a background task refreshes every 10 s; `200` only
  when node-scope ready (store open and owned, audit chain ok, ≥ 1 chain ready = `scaas_node_ready`); body `{"ready",
  "reasons": [...], "chains": {"<key>": {"ready", "reasons"}}}` (= `scaas_chain_ready`). A chain is ready when ≥
  `finality.quorum` RPCs answer within 3 s, indexer lag `head_final − indexed ≤ max_index_lag` (configured per chain),
  and its other reasons are empty; otherwise `503` with the JSON reasons. Reasons: store not open or not owner; final
  head missing; index lag; lane used outside the store; issuer failed closed; RPC endpoints disagree on a range's event
  set; `finality violated at <block>`; `chain_uid mismatch`; chain held for an upgradeable program
  (`PROGRAM_UPGRADEABLE`); `audit chain broken`; no gossip peer for 5 min (informational, not fatal for submission).
- `GET /metrics` — Prometheus text, hand-written (no crate). Job counts come from the store (`scaas_relay_jobs`);
  client-side counts (attention, drift alerts) leave the node.

Transitional (BUILT): readiness reads job counts from the legacy client (`relay_stats`), and `/readyz` also requires
the client to answer.

## <a id="metrics"></a>4. Metrics

<a id="metrics"></a><a id="NODE-OPS-0003"></a>**NODE-OPS-0003** — **Metrics = Prometheus text rendered by the existing
hand-written renderer (`admin.rs` `render`); no metrics crate.** Prefix `scaas_`; base units (seconds, bytes, smallest
native unit); counters `_total`; histograms with fixed buckets. Labels only from the allowlist below: never a subject
address, payer, amount, `tx_hash`, job uid, `entry_ref`, open-mesh peer, URL or IP; RPC endpoints and OIDC issuers by
index, because URLs may embed provider keys. **Every counter and latched gauge is emitted at 0 for every configured
label set from process start** (so `increase()` sees the first event). **`[modules] metrics_bind`** (default `""` =
served on `admin_bind`) serves only `/metrics`, `/readyz`, `/healthz`; the `scaas/ops` bundle assumes it, bound to a
private monitoring network or behind an mTLS proxy. Exposing `admin_bind` to monitoring is never recommended; metrics
name tenants, lanes, tokens and balances and are internal data. One dependency less on a small box; a crate swap would
keep every name.

Rules:

- **Label allowlist:** `chain`, `family`, `profile`, `lane` (lane label), `namespace` (incl. `~gateway`, `~mesh`,
  `~dex`), `token` (registered token address), `leg` (existing legs only), `state`, `outcome`, `result`, `class`,
  `stage`, `kind`, `breaker`, `listener`, `route` (templated), `method`, `code_class`, `endpoint` (RPC index), `issuer`
  (OIDC issuer index), `feed`, `table`, `backend`, `carrier`, `topic_kind`, `event`, `door`, `action`, `policy`
  (sponsor policy name), `drill`, `peer` (admitted bus peers only), plus the labels fixed in the tables below. No label
  whose value set grows with traffic.
- **Pre-emission:** counters and latched gauges exist at 0 for every configured chain, lane, namespace, endpoint and
  enum value from process start; the golden test asserts it. Label sets created by traffic (`token` on watched events,
  `route`) are the only lazy ones and are never used in `increase()`-on-first-event alerts.
- Amounts are float64 of the smallest unit (aggregates only; exact accounting is `usage_day`).
- **Buckets** (seconds): job stages 0.5, 1, 2, 5, 10, 20, 30, 60, 120, 300, 600, 1200, 1800, 3600; request/store
  0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5; propagation 0.05, 0.1, 0.25, 0.5, 1, 2, 3, 5, 7,
  10.
- Gauges come from the 10 s snapshot; chain probes run in parallel (today sequential, `admin.rs` ponytail) and
  `scaas_snapshot_age_seconds` exposes staleness. Counters/histograms are atomics read at render. Scrape 15 s.

Existing (BUILT, `admin.rs` `render()`, `submit.rs`; first-release forms `scaas_relay_jobs{chain,state}`,
`scaas_payment_requests_attention{chain}`, `scaas_indexer_lag_blocks{chain}`, `scaas_breaker_open{chain,breaker}`,
`scaas_drift_alerts{chain}`; mesh counters come from a `MeshStats` snapshot of atomics):

| Metric | Type | Labels | Note |
|---|---|---|---|
| `scaas_relay_jobs` | gauge | `chain`, `state` (incl. `dead`) | from the legacy client today; from the store with `namespace` once jobs run from the store |
| `scaas_payment_requests_attention`, `scaas_drift_alerts` | gauge | `chain` | legacy; leave the node |
| `scaas_indexer_lag_blocks` | gauge | `chain` | final head − indexed block |
| `scaas_relayer_balance` | gauge | `chain`, `lane` | smallest gas-coin unit; the account that pays, so on a chain with `fee_bump_lane` every lane reports the fee account |
| `scaas_breaker_open` | gauge | `chain`, `lane`, `breaker` | + `revert_streak`, reported on every lane of the chain |
| `scaas_rpc_failover_answers_total` | counter | `chain` | chain reads answered by an `rpc_urls` endpoint other than the first (the first did not answer); no job is `dead` or order `invalid` on them (`FAILOVER_ANSWER`, [submit-lanes.md](submit-lanes.md#rpc-failover)); 0 on families with no EVM `Chain`. BUILT (Fable recheck 5 R5-5) |
| `scaas_lane_reserved_coin` | gauge | `chain`, `lane`, `coin` | 1 for each gas coin of a Sui lane that a sent transaction may still spend; no new transaction takes it until its version moved ([NET-SUI-0010](../networks/sui.md#NET-SUI-0010)) |
| `scaas_fee_unread_total` | counter | `chain`, `lane` | landed transactions (mined, reverted, or `Rejected` after they were billed) whose fee `tx_fee` could not read, so the gas budget missed that fee; each is also a warning in the log naming the transaction. BUILT (ua-portable-soroban B9a) |
| `scaas_submit_bump_skipped_consumed_total` | counter | none today; `chain`, `lane` added with the metrics core | consumption check |
| `scaas_config_toml_drift` | gauge | — | [NODE-STO-0003](store.md#NODE-STO-0003) |

Job API, feeds, store, admin, audit, OIDC (SPECIFIED):

| Metric | Type | Labels |
|---|---|---|
| `scaas_job_api_requests_total` | counter | `route`, `code`, `namespace` |
| `scaas_job_accept_total` | counter | `chain`, `namespace`, `result` |
| `scaas_job_transition_total` | counter | `chain`, `result` (`ok`, `moved`, `unknown`) |
| `scaas_feed_client_cursor`, `scaas_feed_last_poll_seconds` | gauge | `namespace`, `feed` (`scaas_feed_last_poll_seconds` = seconds since the last poll at render time) |
| `scaas_feed_head` | gauge | `feed` |
| `scaas_index_cursor` | gauge | `chain` |
| `scaas_store_owner_epoch`, `scaas_store_fencing_lost_total` | gauge / counter | — |
| `scaas_admin_mutations_total` | counter | `route`, `actor_kind`, `result` |
| `scaas_admin_cli_total` | counter | `action` |
| `scaas_admin_login_total` | counter | `result` (`ok`, `bad`, `locked`) |
| `scaas_audit_head_seq` | gauge | — (one series; the head hash is logged, not a label; replaces `scaas_audit_head_info{hash}`) |
| `scaas_oidc_rejections_total` (with the jwks counter: `scaas_oidc_*{issuer}`) | counter | `issuer` (index), `reason` |
| `scaas_oidc_jwks_refresh_total` | counter | `issuer`, `result` |
| `scaas_fee_recipient_changed_total` | counter | `chain` |
| `scaas_lane_foreign_nonce_total`; `scaas_lane_foreign_nonce` (0/1, latched until the lane leases) | counter; gauge | `chain`, `lane` |
| `scaas_finality_quorum` | gauge | `chain` (single-provider trust visible) |
| `scaas_grief_*` | counter/gauge | `namespace`, `chain` (aggregate only, [NODE-LANE-0015](submit-lanes.md#NODE-LANE-0015)) |
| `scaas_app_requests_total` | counter | `path_class` |
| `scaas_sponsor_jobs_total`, `scaas_sponsor_cost_spent`, `scaas_sponsor_budget_remaining_ratio`, `scaas_sponsor_reserved` | counter, gauges | `policy`, `chain`, `result` ([sponsorship.md#metrics](sponsorship.md#metrics); no payer label) |
| `scaas_deny_entries`; `scaas_deny_refused_total`; `scaas_deny_changes_total` | gauge; counters | `chain`; `chain`, `door`; `action` ([denylist](#denylist)) |

Node, chains, jobs, lanes, RPC, store (SPECIFIED):

| Metric | Type | Labels | Source / meaning |
|---|---|---|---|
| `scaas_build_info` (=1); `scaas_process_start_time_seconds`, `scaas_process_resident_memory_bytes`; `scaas_snapshot_age_seconds` | gauge | `version`, `commit` / — | binary, `/proc/self/statm`, snapshot |
| `scaas_node_ready` | gauge 0/1 | — | node-scope readiness: store open and owned, audit chain ok, ≥ 1 chain ready |
| `scaas_chain_ready` | gauge 0/1 | `chain` | that chain's `/readyz` reasons are empty |
| `scaas_chain_info` (=1), `scaas_chain_state` (0/1) | gauge | `chain`, `family`, `profile` / `chain`, `state` | config, store |
| `scaas_job_terminal_total`, `scaas_job_late_revert_total` | counter | `chain`, `outcome` / `chain` | [NODE-OPS-0006](#NODE-OPS-0006) |
| `scaas_job_stage_seconds` | histogram | `chain`, `stage` | [NODE-OPS-0007](#NODE-OPS-0007) |
| `scaas_simulation_total` | counter | `chain`, `result` (`ok`, `revert_consumed`, `revert_dead`, `transient`, `gas_cap`) | [NODE-LANE-0023](submit-lanes.md#NODE-LANE-0023) |
| `scaas_submit_broadcast_total`, `scaas_submit_fee_cap_reached_total` | counter | `chain`, `lane` | first broadcasts; replacement wanted at the cap |
| `scaas_submit_replacements_total` | counter | `chain`, `kind` (`bump`, `gapfill`, `resend`) | [submit-lanes.md#nonce-plan](submit-lanes.md#nonce-plan) |
| `scaas_submit_reverted_total` | counter | `chain`, `class` (`race`, `other`) | [NODE-OPS-0006](#NODE-OPS-0006) |
| `scaas_lane_inflight` | gauge | `chain`, `lane` | `signed` + `broadcast` rows + adopted nonces |
| `scaas_lane_head_stuck_seconds` | gauge | `chain`, `lane` | seconds since `nonce_at(latest)` last advanced while `latest ≤ journal_max`; 0 otherwise (covers adopted nonces) |
| `scaas_lane_foreign_nonce` | gauge 0/1, latched until the lane leases again | `chain`, `lane` | foreign-nonce state ([store.md#durability](store.md#durability); the counter stays) |
| `scaas_lane_cost_native_total` | counter | `chain`, `lane` | measured fee paid ([NODE-OPS-0011](#NODE-OPS-0011)) |
| `scaas_relayer_balance_floor` | gauge | `chain`, `lane` | `min_relayer_balance` |
| `scaas_rpc_requests_total` | counter | `chain`, `endpoint`, `result` (`ok`, `error`, `timeout`) | adapter |
| `scaas_rpc_head_lag_blocks` | gauge | `chain`, `endpoint` | max head − this endpoint's head |
| `scaas_rpc_quorum_disagreement_total` | counter | `chain` | ≥ 2 hashes at the candidate final head |
| `scaas_indexer_last_progress_timestamp_seconds`, `scaas_final_head_block_time_seconds` | gauge | `chain` | last committed range; chain timestamp of the final head |
| `scaas_indexer_finality_violated` | gauge 0/1 | `chain` | [NODE-OPS-0012](#NODE-OPS-0012) (a) |
| `scaas_audit_chain_ok` | gauge 0/1 | — | [NODE-OPS-0012](#NODE-OPS-0012) (b) |
| `scaas_http_request_seconds` | histogram | `listener`, `route`, `method`, `code_class` | all listeners |
| `scaas_store_info` (=1), `scaas_store_restore_epoch` | gauge | `backend`, `store_id`, `schema_version` / — | store identity |
| `scaas_store_tx_seconds` | histogram | `kind` (`journal`, `transition`, `accept`, `feed`, `audit`, `purge`) | store |
| `scaas_store_tx_retries_total` | counter | `reason` (`serialization`, `deadlock`, `busy`) | store backends |
| `scaas_store_commit_unknown_total`, `scaas_store_lock_ping_failures_total` | counter | — | store backends |
| `scaas_store_size_bytes` | gauge | — | file size (SQLite + WAL) / `pg_database_size` / `information_schema`, every 60 s |
| `scaas_store_rows` | gauge | `table` (`job`, `job_event`, `feed_item`, `audit_log`, `intent`) | `seq_counter` value − purge floor (no `COUNT(*)`) |
| `scaas_mesh_propagation_seconds` | histogram | `chain`, `carrier` (`gossip`, `bus_https`, `bus_quic`) | receive − `hub.published_at`, clamped at 0 |
| `scaas_watch_events_total` | counter | `chain`, `token`, `event` | [NODE-OPS-0008](#NODE-OPS-0008); lazy per token |
| `scaas_wrapper_leg_backing_ratio` | gauge | `chain`, `token`, `leg` | [NODE-OPS-0008](#NODE-OPS-0008); tier 2 = leg 0 |
| `scaas_gas_cost_native_total` | counter | `chain`, `namespace` | [NODE-OPS-0011](#NODE-OPS-0011) |
| `scaas_token_gas_cost_native_total`, `scaas_fee_earned_total` | counter | `chain`, `token` | `token = "call"` for non-token call targets; fees in token base units |

Watched events (`event`): asset suite `OrderRecorded`, `OrderRevoked`, `ForcedTransfer`, `AccountFrozen`,
`AccountUnfrozen`, `Paused`, `Unpaused`, `FeatureDisabled`, `RoleGranted`, `RoleRevoked`, `AttesterSet`; token wrappers
`WrapDisabled`, `GuardianRenounced`, `MinterRenounced`, `RateChangeProposed`, `RateChanged`, `RateChangeCancelled`,
`RateAdminRenounced`; factory `EnvPublished`, `ImplementationDeployed`, `TokenImplementationDeprecated`, `TokenKindEnabled` (`IOpenFactory.sol`, plan 5g-Z2). Only
registered tokens and configured factories. (`MetaNonceCancelled` is a subject's own action, handled by the
consumption check; not an ops event.)

External: `scaas_backup_last_success_timestamp_seconds{backend}`, `scaas_backup_interval_seconds{backend}`,
`scaas_dr_drill_*{drill}` ([NODE-RUN-0004](runbooks.md#NODE-RUN-0004)), `scaas_watch_code_hash_changed{chain,token}`
([NODE-OPS-0008](#NODE-OPS-0008) (b)) from textfiles; blackbox `probe_success`; node_exporter.

Mesh (bus) metrics:

| Metric | Type | Labels |
|---|---|---|
| `scaas_mesh_ingest_total` | counter | `chain`, `source` (gateway\|job\|peer\|gossip), `result` (accepted\|duplicate\|`<CODE>`) |
| `scaas_mesh_store_rows` | gauge | `state` |
| `scaas_mesh_peer_up` | gauge | `peer` (name) — last pull succeeded |
| `scaas_mesh_peer_last_pull_seconds` | gauge | `peer` |
| `scaas_mesh_peer_cursor_resets_total` | counter | `peer` (store_id changed) |
| `scaas_mesh_served_total` | counter | `peer`, `route` |
| `scaas_mesh_rate_limited_total` | counter | `peer`, `direction` (in\|out) |
| `scaas_mesh_outcome_total` | counter | `chain`, `outcome` (landed\|landed_elsewhere\|superseded\|consumed_unknown\|failed\|expired) |
| `scaas_mesh_exclusive_violations_total` | counter | `peer` |
| `scaas_mesh_private_from_open_total` | counter | `peer` |
| `scaas_submit_bump_skipped_consumed_total` | counter | `chain`, `lane` (also for job-API work) |
| `scaas_submit_inflight_dup_total` | counter | `chain` (a path found the digest already in flight, G2) |

These are the only mesh counters (no client-side copy). `/readyz` adds a reason when `[mesh]` is on and the store is
not open.

<a id="NODE-OPS-0002"></a>**NODE-OPS-0002** — **Gossip metrics** (prefix `scaas_`; per-peer details stay in the admin API,
no per-peer metric labels on the open mesh: unbounded cardinality):

| Metric | Type | Labels |
|---|---|---|
| `scaas_gossip_peers` | gauge | `carrier` (quic, tcp), `direction` |
| `scaas_gossip_mesh_peers` | gauge | `topic_kind` (intent, hint, dex, announce), `chain` |
| `scaas_gossip_messages_total` | counter | `topic_kind`, `chain`, `result` (accept, ignore, reject), `code` |
| `scaas_gossip_published_total` | counter | `topic_kind`, `chain` |
| `scaas_gossip_validation_seconds` | histogram | `topic_kind`, `stage` |
| `scaas_gossip_rpc_checks_total` | counter | `chain`, `result` (fresh, stale, skipped, error) |
| `scaas_gossip_score` | histogram | — (distribution, no per-peer label) |
| `scaas_gossip_graylisted`, `scaas_gossip_banned` | gauge | — |
| `scaas_gossip_hints_total` | counter | `chain`, `result` (consumed, not_yet, false, ignored) |
| `scaas_gossip_sync_total` | counter | `kind`, `direction`, `result` |
| `scaas_gossip_dex_replica_orders` | gauge | `chain`, `market` |
| `scaas_gossip_dex_head_mismatch_total` | counter | `chain`, `market` |
| `scaas_gossip_dex_unbound_total` | counter | `chain`, `result` (claimed, lost_claim, settled, lost_race, cancel_pending) |
| `scaas_gossip_validation_queue` | gauge | — |
| `scaas_gossip_assign_total` | counter | `chain`, `result` (assigned, landed, missed) |
| `scaas_gossip_shared_lane_total` | counter | — |
| `scaas_tls_handshake_failures_total` | counter | `listener`, `reason` |
| `scaas_bus_requests_total` | counter | `carrier` (https, quic), `op`, `code` |

<a id="NODE-OPS-0007"></a>**NODE-OPS-0007** — **Job timing = `scaas_job_stage_seconds{chain,stage}`**, `stage ∈ queue`
(accepted → first `leased`), `sign` (`leased` → `signed`), `include` (first broadcast → `mined`), `finalize` (`mined`
→ final range covering the mined block), `broadcast_final` (= W3B-04), `e2e`. The last three use a bounded in-memory
map keyed by **job uid** (`accepted_at, broadcast_at, mined_at, mined_block`), drained when the indexer writes a range
with `to_block ≥ mined_block` (works for `call` txs and bumped hashes); lost on restart (samples lost, never wrong). No
new `job` index for a metric; a restart drops ≤ one finality window of samples. `// ponytail: in-memory finalize map
(cap 50 000); persist only if restarts make W3B-04 blind.`

<a id="pool-ops"></a>**What an operator sees of the pools** (Change 2026-12-25; the pool node specs' PQP-0136 and
ZAP-0094; **SPECIFIED**, the node's pool round; one text for §4, [§8](#alerts) and [§10](#logs)).

- **Metrics**, labelled by chain and token only, never by a nullifier, a deposit number, a label or a UA: pool jobs by
  state and waiting reason; claims held; work units spent and jobs held back for the budget; journaled pool nonces
  awaiting settlement and the oldest one's age; for the PQZ pool also verdict requests by outcome class (with the
  verdict part).
- **Alerts:** a journaled pool nonce unsettled for longer than the chain's finality time plus `stuck_after_secs` (the
  finality time is no setting: what the chain's `finality_mode` and `finality_depth` take at its block time); a lane not
  leasing for an unexplained winner ([NODE-LANE-0009](submit-lanes.md#NODE-LANE-0009)); for the PQZ pool any job under
  `POOL_QUORUM_UNFIT`.
- **Logs** carry a pool job's `uid` and `intent_id`, never a proof, a verdict signature, a request signature or any
  other signature of the job.

## 5. Ops watch

<a id="payment-kems-job-shape"></a>**Operator note: the EVM registration job shape changed (BUILT, plan 2026-12-05-pqz-anonymity-l2
Task 25c, [CTR-UA-0075](../contracts/accounts.md#CTR-UA-0075)).** Every EVM registration job (`register`, `registerMsig`,
`registerWebAuthn`, `registerMuSig2`, `registerFrost`, `registerBlsMulti`) carries `args.attrs.paymentKems`, `[]` when the
UA registers no payment KEM entry; a job on the old shape is `BAD_PAYLOAD: args.attrs.paymentKems: missing` (zero sends),
and more than 256 entries are refused before simulation (the node's bound on the list; the registry takes one entry
per listed family and checks the rest; the field's rule is [job-api.md's registry row](job-api.md#named-entries)). The six selectors and `UARegistered`'s topic 0 moved with the
registry release ([NODE-GW-0003](gateway.md#NODE-GW-0003)): a client or indexer on the old ABI sends to no entry and sees no
registration. Soroban registration jobs are unchanged. The sponsored registration blob (`v: 1`) is unchanged; the SDK
adds the empty list when it builds the call from a blob.

<a id="payment-request-job-shape"></a>**Operator note: the `setPaymentRequest` job shape changed (BUILT, plan
2026-12-05-pqz-anonymity-l2 Task 25d, [CTR-UA-0075](../contracts/accounts.md#CTR-UA-0075)'s Change of 2026-12-13).** The
published payment request gains `kemPkHash` between `kemVersion` and `k`, always named (the zero word written out when the
request names no key). A job built for the old shape is refused `BAD_PAYLOAD: args.kemPkHash: missing`, never sent; the
selector moved `0x55904983` → `0xd25ec809` with the registry release ([NODE-GW-0003](gateway.md#NODE-GW-0003)), so a
client on the old ABI sends to no entry. The event `UAPaymentRequestSet` is unchanged; `paymentRequests` and
`paymentRequestLatest` return the word (a reader on the old ABI decodes them wrongly). The field's rule is
[job-api.md's registry row](job-api.md#named-entries).

<a id="ops-watch"></a><a id="NODE-OPS-0008"></a>**NODE-OPS-0008** — **Ops watch for registered EVM/Hedera tokens**: (a)
**in the node**: leg backing (`underlying.balanceOf(token) ÷ reserve_i`, only for legs that exist) polled every 300 s
(~10 reads per token per 5 min; a wrapper drain is one block, so polling only shortens the reaction) at the final
head, and **watched events** from the final feed (label `token`); (b) **outside the node**: code-hash pins — token,
underlyings, `rateAdmin`, `guardian`, `issuer`, `compliance`, `registry`, EIP-1967 implementation and beacon slots — by
the `scaas/ops/watch-code-hash` script, which reads the token list (admin API with an OIDC machine token, or a static
file), keeps its pins in its own state file, latches `scaas_watch_code_hash_changed{chain,token}` in a textfile until
`--repin`. Non-EVM upgrade signals (Solana upgrade authority, Aptos package upgrades, Sui `UpgradeCap`) PLANNED.
Backing needs the node's registry and final head; code hashes need nothing from the node, so they stay out of it. Admin
view: `GET /v1/admin/chains/{key}/watch` (backing ratios per leg, last watched events).

<a id="regulated-legs"></a>**Regulated legs** (BUILT, ua-mtx-merge T35; [NODE-DEX-0011](dex-venue.md#NODE-DEX-0011),
[CTR-AS-0016](../contracts/asset-suite.md#CTR-AS-0016)). A chain whose DEX lists a regulated token (kinds 8–13) with `ALLOWLIST`
or `DENYLIST` on sets `compliance_registry` and `compliance_registry_codehash` (the deployments JSON's keys of the same names);
the venue checks the code hash when it loads and does not start on another code. **Operator step, not the deploy's (owner
2026-11-06):** after `createDex`, the registry admin (a contract or an `msig`) signs `attest([venue, venue.puller()], [8, 8],
[2^64−1, 2^64−1])` (`ELIGIBLE_CONTRACT`); the node signs nothing and holds no role. Until the rows exist the venue logs
`alert = "VENUE_NOT_ELIGIBLE"` per leg at load and refuses orders on the leg by that name. A token of a regulated kind that does not
answer this node's `IRegulatedToken` halts its markets and is refused as `REGULATED_INTERFACE_UNKNOWN`, alerted at load by that
name ([the views that changed](#payment-from-state-views)). The indexer's regulated alerts
(`OrderRecorded`, `RelaxProposed`, `AccountFrozen`, `Paused`) are `warn` lines with `alert = <event>` and `alert: true` rows
of the feed ([indexer-feeds.md](indexer-feeds.md)); no metric yet.

## 6. Integrity

<a id="integrity"></a><a id="NODE-OPS-0012"></a>**NODE-OPS-0012** — **Integrity rechecks**: (a) at indexer start, before
the first range, and every 600 s (inside the 30-min P1 window, one header read per chain) the indexer re-reads the hash
at `chain_index.indexed_block` from ≥ `quorum` endpoints; a quorum answering a different hash ⇒ the chain's indexer
holds, `scaas_indexer_finality_violated{chain} = 1`, `/readyz` reason `finality violated at <block>`; the start-time
check re-derives the hold after any restart. (b) The audit hash chain is verified from the first row at start and every
24 h; a break ⇒ `scaas_audit_chain_ok = 0`, `/readyz` reason `audit chain broken`. No automatic state change or feed
rewind. (c) Recovery: CLI `scaas-node index reset --chain <key> --to <block> --confirm <block>` (node stopped, owner
lock, audited); clients reset their own event cursor for that chain to the same block, else the straddle rule drops the
re-delivered events. A violation is a human-judgement event; holding the indexer stops the damage without a schema
change; ≤ 10 min of extra ranges to reconcile.

## <a id="denylist"></a>7. Denylist

<a id="denylist"></a><a id="NODE-OPS-0014"></a>**NODE-OPS-0014** — **Subject denylist — the operator's choice.** An
admin-managed list: the node refuses to relay or serve jobs whose subject, payer or recipient is listed, **at intake and
again at lease**; each entry carries the order reference and the SHA-256 of the order document; every change is
audited. It has **no on-chain effect**: the listed party can still use the contract through other operators or by
self-submission; this node just won't serve. Mesh intents with a listed party are Ignored (local policy, never a peer
fault) and not forwarded. An order binds the operator it is addressed to; that operator needs a precise, evidenced,
reversible lever instead of suspending a namespace or pausing a token. Empty by default; one set lookup. Table
`deny_subject` in [store.md#schema](store.md#schema).

- **Parties** checked at intake on every door (job API, gateway, mesh, DEX, `/v1/ops`) **and at lease** (a job
  requeued from `signed` after a dropped tx is re-checked): meta-tx `m.from`, `m.to`; family op signer and payee; DEX
  maker (taker at match); `call` jobs: target and the addresses decoded for known selectors. Intake match ⇒
  `403 SUBJECT_DENIED` (no order detail); mesh ⇒ Ignore, not forwarded; lease match ⇒ `dead` (`SUBJECT_DENIED`), or
  `hold = 1` if published.
- **On add:** never-published `queued`/`leased` jobs ⇒ `dead`; published ones ⇒ `hold = 1`; `signed`/`broadcast`
  continue (the signed tx can land anyway). DEX: the maker's resting orders are dropped (cancel item on the feed); a
  settle job that goes `dead` takes its trade to `failed` through the existing failed-settle path. The events feed is
  not filtered (clients need chain facts for their books).
- **On lift:** nothing is revived; clients re-push with `generation + 1`.
- **Exits** (refunds, withdrawals) whose only listed party is the source: refused like any other match (the operator's
  choice; the beneficiary can self-submit).
- **Routes:** `GET /v1/admin/deny[?address=]` (operator); `POST /v1/admin/deny` `{chain_key, address, order_ref,
  document_sha256, valid_until?}` and `POST /v1/admin/deny/{id}/lift {lift_ref}` (admin); audited (the log mirror
  writes `***` for the address); hot ≤ 2 s (in-memory set). Lifted/expired rows kept 400 d.
- Metrics carry no address; refusal logs carry `deny_id` and the job/intent id.

## <a id="alerts"></a>8. Alerts

<a id="alerts"></a>Rule file `scaas/ops/prometheus/scaas-rules.yml` (recommended). Every alert carries `severity` and
`runbook` (anchor in [runbooks.md#incidents](runbooks.md#incidents)). `$STORE_MOUNT` is the filesystem holding the
store and `$FEE_BUMP_CHAINS` a regex of the chains that set `params.fee_bump_lane`, empty when none (both set per deployment).

```yaml
groups:
- name: scaas-recording
  rules:
  - record: scaas:w3b01_errors:ratio_rate5m  # same expression for 30m, 1h, 6h, 3d (rename the window)
    expr: |
      sum by (chain) (rate(scaas_job_terminal_total{outcome=~"reverted|expired_after_sign"}[5m]))
      / clamp_min(sum by (chain) (rate(scaas_job_terminal_total{outcome=~"mined|consumed|reverted|expired_after_sign"}[5m])), 1e-9)
  - {record: scaas:signed_terminal:increase1h, expr: 'sum by (chain) (increase(scaas_job_terminal_total{outcome=~"mined|consumed|reverted|expired_after_sign"}[1h]))'}  # also 6h
  - {record: scaas:slo_target_seconds, expr: 'vector(300)', labels: {chain: "evm:100", slo: w3b04}}  # one rule per chain and slo
  - {record: scaas:indexer_stall_seconds, expr: 'vector(300)', labels: {chain: "evm:100"}}  # per chain: max(300, 2 × final-head step), Celo 800
  - {record: scaas:finops_budget_native_30d, expr: 'vector(5e17)', labels: {namespace: acme-erp, chain: "evm:100"}}  # per approved (namespace, chain) budget
- name: scaas-finops-hourly
  interval: 1h
  rules:
  - {record: scaas:gas_cost_native:increase1h, expr: 'sum by (namespace, chain) (increase(scaas_gas_cost_native_total[1h]))'}
- name: scaas-p1
  rules:
  - {alert: ScaasNodeDown, expr: 'up{job="scaas-node"} == 0', for: 2m, labels: {severity: P1, runbook: rb-01-node-down-or-not-ready}}
  - {alert: ScaasNodeAbsent, expr: 'absent(up{job="scaas-node"})', for: 5m, labels: {severity: P1, runbook: rb-01-node-down-or-not-ready}}
  - {alert: ScaasNodeNotReady, expr: 'scaas_node_ready == 0', for: 5m, labels: {severity: P1, runbook: rb-01-node-down-or-not-ready}}
  - {alert: ScaasLaneForeignNonce, expr: 'scaas_lane_foreign_nonce == 1', labels: {severity: P1, runbook: rb-04-foreign-nonce}}
  - {alert: ScaasFencingLost, expr: 'increase(scaas_store_fencing_lost_total[5m]) > 0', labels: {severity: P1, runbook: rb-07-store-owner-loss}}
  - {alert: ScaasLaneHeadStuckHard, expr: 'scaas_lane_head_stuck_seconds > 900', labels: {severity: P1, runbook: rb-03-stuck-lane}}  # 15 min; bumps every 60 s before
  - {alert: ScaasChainNoLaneAvailable, expr: 'min by (chain) (max by (chain, lane) (scaas_breaker_open)) == 1', for: 5m, labels: {severity: P1, runbook: rb-02-breaker-open}}
  - alert: ScaasLaneRunwayCritical
    expr: |
      (scaas_relayer_balance{chain!~"$FEE_BUMP_CHAINS"} - on (chain, lane) scaas_relayer_balance_floor)
        / on (chain, lane) clamp_min(rate(scaas_lane_cost_native_total[1h]), 1e-30) < 3600
    for: 5m
    labels: {severity: P1, runbook: rb-14-runway}
  # $FEE_BUMP_CHAINS, chains with `fee_bump_lane`: every lane reports the one fee account, whose runway is over all its lanes' burn
  - alert: ScaasFeeAccountRunwayCritical
    expr: |
      (max by (chain) (scaas_relayer_balance{chain=~"$FEE_BUMP_CHAINS"}) - max by (chain) (scaas_relayer_balance_floor))
        / on (chain) clamp_min(sum by (chain) (rate(scaas_lane_cost_native_total[1h])), 1e-30) < 3600
    for: 5m
    labels: {severity: P1, runbook: rb-14-runway}
  - {alert: ScaasFinalityViolated, expr: 'scaas_indexer_finality_violated == 1', labels: {severity: P1, runbook: rb-06-chain-halt-or-finality-violation}}
  - {alert: ScaasRpcDivergenceSustained, expr: 'increase(scaas_rpc_quorum_disagreement_total[30m]) > 10', labels: {severity: P1, runbook: rb-05-rpc-divergence}}
  - alert: ScaasIndexerStalled
    expr: |
      (time() - scaas_indexer_last_progress_timestamp_seconds > on (chain) scaas:indexer_stall_seconds)
        unless on (chain) (scaas_chain_state{state="halted"} == 1)
    labels: {severity: P1, runbook: rb-06-chain-halt-or-finality-violation}
  - {alert: ScaasRevertStreak, expr: 'max by (chain) (scaas_breaker_open{breaker="revert_streak"}) == 1', labels: {severity: P1, runbook: rb-16-simulation-gap-revert}}
  - {alert: ScaasWrapperBackingShortfall, expr: 'scaas_wrapper_leg_backing_ratio < 1', labels: {severity: P1, runbook: rb-11-wrapper-shortfall-or-depeg}}
  - {alert: ScaasWatchedCodeHashChanged, expr: 'scaas_watch_code_hash_changed == 1', labels: {severity: P1, runbook: rb-12-code-hash-change}}
  - {alert: ScaasForcedTransfer, expr: 'increase(scaas_watch_events_total{event="ForcedTransfer"}[10m]) > 0', labels: {severity: P1, runbook: rb-13-regulator-order}}  # per token; silenced per token for a planned execution
  - {alert: ScaasAuditChainBroken, expr: 'scaas_audit_chain_ok == 0', labels: {severity: P1, runbook: rb-10-compromised-admin}}
  - alert: ScaasW3B01FastBurn
    expr: |
      scaas:w3b01_errors:ratio_rate1h > (14.4 * 0.005) and scaas:w3b01_errors:ratio_rate5m > (14.4 * 0.005)
        and scaas:signed_terminal:increase1h >= 20
    labels: {severity: P1, runbook: rb-03-stuck-lane}
  - {alert: ScaasBackupVeryStale, expr: 'time() - scaas_backup_last_success_timestamp_seconds > 12 * scaas_backup_interval_seconds', labels: {severity: P1, runbook: rb-08-restore}}
  - {alert: ScaasStoreDiskCritical, expr: 'node_filesystem_avail_bytes{mountpoint="$STORE_MOUNT"} / node_filesystem_size_bytes{mountpoint="$STORE_MOUNT"} < 0.10', labels: {severity: P1, runbook: rb-01-node-down-or-not-ready}}
  - {alert: Watchdog, expr: 'vector(1)', labels: {severity: none}}  # always firing; routed to the external dead-man's switch
- name: scaas-p2
  rules:
  - {alert: ScaasChainNotReady, expr: '(scaas_chain_ready == 0) unless on (chain) (scaas_chain_state{state=~"paused|halted"} == 1)', for: 10m, labels: {severity: P2, runbook: rb-01-node-down-or-not-ready}}
  - {alert: ScaasLaneHeadStuck, expr: 'scaas_lane_head_stuck_seconds > 300', labels: {severity: P2, runbook: rb-03-stuck-lane}}
  - {alert: ScaasFeeCapReached, expr: 'increase(scaas_submit_fee_cap_reached_total[15m]) > 0', labels: {severity: P2, runbook: rb-03-stuck-lane}}
  - {alert: ScaasFeeUnread, expr: 'increase(scaas_fee_unread_total[15m]) > 0', labels: {severity: P2, runbook: rb-02-breaker-open}}
  - {alert: ScaasRpcFailover, expr: 'increase(scaas_rpc_failover_answers_total[15m]) > 0', for: 15m, labels: {severity: P2, runbook: rb-01-node-down-or-not-ready}}  # the first rpc_urls endpoint keeps failing: jobs wait as FAILOVER_ANSWER
  - alert: ScaasLaneRunwayLow
    expr: |
      (scaas_relayer_balance{chain!~"$FEE_BUMP_CHAINS"} - on (chain, lane) scaas_relayer_balance_floor)
        / on (chain, lane) clamp_min(rate(scaas_lane_cost_native_total[6h]), 1e-30) < 4 * 3600
    for: 15m
    labels: {severity: P2, runbook: rb-14-runway}
  - alert: ScaasFeeAccountRunwayLow
    expr: |
      (max by (chain) (scaas_relayer_balance{chain=~"$FEE_BUMP_CHAINS"}) - max by (chain) (scaas_relayer_balance_floor))
        / on (chain) clamp_min(sum by (chain) (rate(scaas_lane_cost_native_total[6h])), 1e-30) < 4 * 3600
    for: 15m
    labels: {severity: P2, runbook: rb-14-runway}
  - {alert: ScaasBreakerOpen, expr: 'scaas_breaker_open == 1', for: 10m, labels: {severity: P2, runbook: rb-02-breaker-open}}
  - {alert: ScaasSimulationGapRevert, expr: 'increase(scaas_submit_reverted_total{class="other"}[15m]) > 0', labels: {severity: P2, runbook: rb-16-simulation-gap-revert}}
  - {alert: ScaasRpcDivergence, expr: 'increase(scaas_rpc_quorum_disagreement_total[15m]) > 0', labels: {severity: P2, runbook: rb-05-rpc-divergence}}
  - alert: ScaasW3B01SlowBurn
    expr: |
      scaas:w3b01_errors:ratio_rate6h > (6 * 0.005) and scaas:w3b01_errors:ratio_rate30m > (6 * 0.005)
        and scaas:signed_terminal:increase6h >= 20
    labels: {severity: P2, runbook: rb-03-stuck-lane}
  - alert: ScaasFinalityLatencySLO
    expr: |
      histogram_quantile(0.95, sum by (chain, le) (rate(scaas_job_stage_seconds_bucket{stage="broadcast_final"}[1h])))
        > on (chain) scaas:slo_target_seconds{slo="w3b04"}
    for: 30m
    labels: {severity: P2, runbook: rb-06-chain-halt-or-finality-violation}
  - alert: ScaasFeedClientStalled
    expr: |
      scaas_feed_last_poll_seconds > 600
        and on (namespace) (sum by (namespace) (scaas_relay_jobs{state=~"queued|leased|signed|broadcast"}) > 0)
    labels: {severity: P2, runbook: rb-15-feed-client-stalled}
  - {alert: ScaasStoreCommitUnknown, expr: 'increase(scaas_store_commit_unknown_total[1h]) > 0', labels: {severity: P2, runbook: rb-07-store-owner-loss}}
  - {alert: ScaasBackupStale, expr: 'time() - scaas_backup_last_success_timestamp_seconds > 3 * scaas_backup_interval_seconds', labels: {severity: P2, runbook: rb-08-restore}}
  - {alert: ScaasBackupMetricAbsent, expr: 'absent(scaas_backup_last_success_timestamp_seconds)', for: 1h, labels: {severity: P2, runbook: rb-08-restore}}
  - {alert: ScaasStoreDiskLow, expr: 'node_filesystem_avail_bytes{mountpoint="$STORE_MOUNT"} / node_filesystem_size_bytes{mountpoint="$STORE_MOUNT"} < 0.20', labels: {severity: P2, runbook: rb-01-node-down-or-not-ready}}
  - {alert: ScaasRestartLoop, expr: 'changes(scaas_process_start_time_seconds[1h]) > 3', labels: {severity: P2, runbook: rb-01-node-down-or-not-ready}}
  - {alert: ScaasWatchedEvent, expr: 'increase(scaas_watch_events_total{event!="ForcedTransfer"}[10m]) > 0', labels: {severity: P2, runbook: rb-13-regulator-order}}
  - {alert: ScaasFeeRecipientChanged, expr: 'increase(scaas_fee_recipient_changed_total[10m]) > 0', labels: {severity: P2, runbook: rb-10-compromised-admin}}
  - {alert: ScaasAdminLoginFailures, expr: 'sum by (instance) (increase(scaas_admin_login_total{result=~"bad|locked"}[10m])) > 20', labels: {severity: P2, runbook: rb-10-compromised-admin}}
  - {alert: ScaasSponsorBudgetExhausted, expr: 'scaas_sponsor_budget_remaining_ratio == 0', labels: {severity: P2, runbook: rb-14-runway}}
  - {alert: ScaasDenylistChanged, expr: 'increase(scaas_deny_changes_total{action!="expire"}[10m]) > 0', labels: {severity: P2, runbook: rb-13-regulator-order}}
  - {alert: ScaasGossipIsolated, expr: 'sum by (instance) (scaas_gossip_peers) == 0', for: 10m, labels: {severity: P2, runbook: rb-17-gossip-degraded}}
- name: scaas-p3
  rules:
  - alert: ScaasRevertRateGuard
    expr: |
      sum by (chain) (increase(scaas_submit_reverted_total[7d]))
        / clamp_min(sum by (chain) (increase(scaas_submit_broadcast_total[7d])), 1) > 0.005
    labels: {severity: P3, runbook: rb-16-simulation-gap-revert}
  - alert: ScaasConsumedOnPrivate
    expr: |
      sum by (chain) (increase(scaas_job_terminal_total{outcome="consumed"}[1d]))
        / clamp_min(sum by (chain) (increase(scaas_job_terminal_total{outcome=~"mined|consumed|reverted|expired_after_sign"}[1d])), 1) > 0.01
        and on (chain) scaas_chain_info{profile="private"}
    labels: {severity: P3, runbook: rb-04-foreign-nonce}
  - {alert: ScaasSponsorBudgetLow, expr: 'scaas_sponsor_budget_remaining_ratio < 0.20', labels: {severity: P3, runbook: rb-14-runway}}  # 20 %
  - {alert: ScaasNamespaceBudget90, expr: 'sum_over_time(scaas:gas_cost_native:increase1h[30d]) > on (namespace, chain) (0.9 * scaas:finops_budget_native_30d)', labels: {severity: P3, runbook: rb-14-runway}}
  - {alert: ScaasStoreSlow, expr: 'histogram_quantile(0.99, sum by (le) (rate(scaas_store_tx_seconds_bucket{kind="journal"}[15m]))) > 0.05', for: 15m, labels: {severity: P3, runbook: rb-07-store-owner-loss}}
  - alert: ScaasRpcEndpointErrors
    expr: |
      sum by (chain, endpoint) (rate(scaas_rpc_requests_total{result!="ok"}[10m]))
        / clamp_min(sum by (chain, endpoint) (rate(scaas_rpc_requests_total[10m])), 1e-9) > 0.2
    for: 10m
    labels: {severity: P3, runbook: rb-05-rpc-divergence}
  - {alert: ScaasGossipThinMesh, expr: 'min by (instance, chain) (scaas_gossip_mesh_peers{topic_kind="intent"}) < 4', for: 15m, labels: {severity: P3, runbook: rb-17-gossip-degraded}}
  - {alert: ScaasMeshPropagationSlow, expr: 'histogram_quantile(0.95, sum by (carrier, le) (rate(scaas_mesh_propagation_seconds_bucket[30m]))) > 3', for: 30m, labels: {severity: P3, runbook: rb-17-gossip-degraded}}
  - {alert: ScaasW3B01Trend, expr: 'scaas:w3b01_errors:ratio_rate3d > 0.005', labels: {severity: P3, runbook: rb-03-stuck-lane}}
  - {alert: ScaasMemoryHigh, expr: 'scaas_process_resident_memory_bytes > 512 * 1024 ^ 2', for: 30m, labels: {severity: P3, runbook: rb-01-node-down-or-not-ready}}  # 2× the capacity budget
  - {alert: ScaasSnapshotStale, expr: 'scaas_snapshot_age_seconds > 60', for: 10m, labels: {severity: P3, runbook: rb-01-node-down-or-not-ready}}
  - {alert: ScaasConfigDrift, expr: 'scaas_config_toml_drift > 0', labels: {severity: P3, runbook: rb-01-node-down-or-not-ready}}
  - {alert: ScaasAppAvailability, expr: 'avg_over_time(probe_success{job="scaas-app"}[30d]) < 0.995', labels: {severity: P3, runbook: rb-01-node-down-or-not-ready}}
  - {alert: ScaasDrillOverdue, expr: 'time() - scaas_dr_drill_last_success_timestamp_seconds > 1.5 * scaas_dr_drill_cadence_seconds', labels: {severity: P3, runbook: rb-08-restore}}  # seeded 0 at install
```

Prometheus retention ≥ 35 d (the 30 d budget windows plus margin); long-term FinOps is `usage_day`.

Routing (`scaas/ops/alertmanager.example.yml`): token alerts (`ScaasForcedTransfer`, `ScaasWatchedEvent`,
`ScaasWrapperBackingShortfall`, `ScaasWatchedCodeHashChanged`) go to the **issuer** (and compliance for regulated
tokens) as well as the node operator; `ScaasNamespaceBudget90`, `ScaasSponsorBudget*` to the finance owner of the
namespace/sponsor account; `ScaasFeedClientStalled` to the ERP admin; everything else to the node operator, who owns the
Alertmanager. `Watchdog` goes to the external dead-man's switch (expected every ≤ 5 min). Group by `chain`; repeat P1
every 30 min until acknowledged.

Dashboards (`scaas/ops/grafana/*.json`, three):

| Dashboard | Panels |
|---|---|
| Overview | SLO table with remaining error budget; firing alerts; chains by state and readiness; build info, restarts, snapshot age; FinOps cost per namespace/token, fees, sponsor spend vs budget; backing ratios and watched events |
| Submit and chains | stage latencies per chain; terminal outcomes; simulation results; replacements; inflight, head-stuck, breakers, balances and runway per lane; final head age, indexer lag/progress; RPC errors, head lag, disagreements; job API and feed poll age per namespace; mesh/gossip peers, propagation |
| Store, DR and security | journal latency, retries, commit unknown, fencing epoch, size and rows, backup and drill age, restore epoch; logins, OIDC rejections, admin mutations, CLI actions, fee-recipient and denylist changes, audit chain |

The console app's metrics screen and its `metricsDashboardUrl` link to Overview. Tests: golden renderer tests (new
families, pre-emitted zeros); promtool `test rules` for every alert, including a foreign nonce and an audit break present
at process start; `revert_streak` boundary (2 vs 3 in 15 min, `race` excluded) and survival across restart; the
capacity load test runs alone.

## 9. Traces

<a id="traces"></a><a id="NODE-OPS-0009"></a>**NODE-OPS-0009** — **Traces: no OpenTelemetry SDK in the v1 binary.**
Gateway and job API accept a W3C `traceparent` (the `POST /v1/jobs` header applies to every item); the trace id (32
hex) is stored as `job.trace_id` (`job.trace_id TEXT NULL`, 32 hex; absent ⇒ generated) and carried by lifecycle log lines and jobs-feed items. Span
names are fixed now; OTLP export = cargo feature `otel`, default off (PLANNED). OpenTelemetry + OTLP + `tonic` would be
the node's heaviest dependency set; `job_event` already is a durable per-job trace. Until export exists, correlation is
via logs.

Span model (names normative; v1 emits them as log events with `span` and `trace_id`):

| Span | Starts / ends | Attributes |
|---|---|---|
| `scaas.job` | accept → terminal (or final) | `job_uid`, `namespace`, `chain_key`, `kind`, `origin.producer`, `entry_ref` (if any), `mode`, `batch`, `nonce` (subject), `bus_scope` |
| `scaas.job.accept` | request → committed | `result`, `error_code` |
| `scaas.job.simulate` | per attempt | `result`, `gas_estimate`, `error_code` |
| `scaas.job.sign` | lease → journal commit | `lane`, `outer_nonce`, `tx_hash` |
| `scaas.job.broadcast` | each send/replacement | `tx_hash`, `kind` (`first`, `bump`, `resend`), `max_fee`, `priority_fee` |
| `scaas.job.include` | first broadcast → receipt | `gas_used`, `effective_gas_price`, `cost_native`, `block_number`, `outcome` |
| `scaas.job.finalize` | receipt → final range | `finality_depth` (mode/depth/quorum), `to_block` |

Trace contract: every submission span carries `chain_key`, `lane` (address), `tx_hash`, `gas_used`,
`effective_gas_price`, `entry_ref`, `mode`, `batch`/`nonce`, `finality_depth`, `job_uid`, `namespace`. No payload,
subject address or amount ([logs](#logs)). An ERP `traceparent` joins its outbox → push trace to the node's spans.
Traces never cross nodes (envelopes carry no trace field; a peer's landing shows as `consumed`).

## <a id="logs"></a>10. Logs

<a id="logs"></a><a id="NODE-OPS-0010"></a>**NODE-OPS-0010** — **Logs = JSON lines in production** (`[log] format = "json"
| "text"`, default `text`; any deployment holding value runs `json`). Never logged: payloads, signatures, subject
addresses (`from`, `to`, payer, payee, maker, denylisted parties), amounts, salts, openings, secrets, tokens, HMAC
headers, passwords, RPC URLs. Allowed: lane and contract addresses, `tx_hash`, digests, job uid, `entry_ref` (random),
`namespace`, `trace_id`, `deny_id`; source IPs only in auth-failure and rate-limit lines. **Every `audit_log` row is
mirrored as a `warn`-level log event** (`event = "audit"`; secrets and deny addresses as `***`) so a lost store's last
audit entries survive off-host ([NODE-RUN-0002](runbooks.md#NODE-RUN-0002)) and survive a `warn`-only sink. **Retention
≤ 30 d (= `job_retention_secs`)** at every log sink; **backups and evidence copies ≤ 7 d**, so a node-held copy of
pseudonymous job data lives ≤ 37 d (the erasure procedure of [INT-ERP-0024](../integration.md#INT-ERP-0024) relies on it).
An auditor gets a 30-day log window; long-term evidence is the audit table and the chain.

One JSON object per line on stdout (journald/container runtime ships it). Fields:

| Field | When | Note |
|---|---|---|
| `ts` (RFC 3339, ms, UTC), `level`, `target`, `msg` | always | `tracing-subscriber` feature `json` (crate already a dependency) |
| `store_id`, `incarnation` | always (span fields) | correlate restarts and restores |
| `chain`, `lane`, `namespace`, `job_uid`, `trace_id`, `span` | job and lane work | |
| `state_from`, `state_to`, `outer_nonce`, `tx_hash`, `digest`, `error_code`, `attempt` | transitions | `error_code` = decoded custom error or node code |
| `listener`, `route`, `method`, `status`, `dur_ms`, `request_id`, `key_id` | requests | `key_id` is the public id; no headers |
| `event = "audit"` + `actor_kind`, `actor`, `roles`, `route`, `target`, `result`, `before`, `after`, `row_hash` | every audit row, at `warn` | `***` for secrets and deny addresses (`deny_id` kept) |
| `source_ip` | auth failures, rate limits only | personal data: same 30 d retention |
| `peer_id`, `deny_id` | mesh/gossip lines; denylist refusals | not persons |

Levels: `error` = needs a human; `warn` = degraded and audit events; `info` = transitions; `debug` off in production.
Identical non-audit `warn` lines ≤ 1/10 s per (target, chain). Erasure requests need no node action because no
node-held copy outlives job retention + backup retention. Simulation failures and decoded reasons are logged with the
job (the incident log of an operator is its log sink). Log redaction is tested (no payload/address/amount/secret in an
e2e run, grep-based).

## <a id="finops"></a>11. FinOps

<a id="finops"></a><a id="NODE-OPS-0011"></a>**NODE-OPS-0011** — **FinOps measurement**: the cost columns (`gas_used`,
`gas_price`, `cost_native`) are filled for every job at `mined`/`reverted` and for gap-fillers; the same transaction
upserts a durable daily rollup **`usage_day`** ([store.md#schema](store.md#schema); 400 d = a fiscal year plus a
month). Conversion to the reporting currency happens only in the report, with an operator-supplied price file.
**Budget alarms are Prometheus rules; enforcement stays with the `gas_budget` breaker
([NODE-LANE-0005](submit-lanes.md#NODE-LANE-0005)), sponsor budgets ([NODE-SPN-0002](sponsorship.md#NODE-SPN-0002)) and
`max_live_jobs`.** Jobs are purged after 30 d, Prometheus retention is short, and `~gateway`/`~mesh` costs are booked by
no client, so the rollup is needed; cost: one small upsert per terminal job.

**Soroban spend limits are mandatory** ([NET-SOR-0014](../networks/soroban.md#NET-SOR-0014); controller call under the owner's
ruling of 2026-11-01, owner may override; **BUILT**, ua-portable-soroban B9a). A `soroban` chain with `modules.submit` on does not
start unless `[chains.breaker]` sets both `gas_budget_per_hour` and `min_relayer_balance` above 0 and `params` sets
`max_resource_fee_per_job` above 0 ([NET-SOR-0029](../networks/soroban.md#NET-SOR-0029), owner 2026-11-02; stroops; the error names
the chain). Why a refusal and not a default: a job is free to the client and its fee is the lane's, the amount is a money
decision for the operator's finance owner, and a default would be an XLM figure nobody chose on a family that also serves
Pi. An indexer-only node (`modules.submit` off) has no lane to limit and needs neither. `node.example.toml` sets 100 XLM an
hour, a 10 XLM floor and a 12 XLM cap per job on both Soroban chains as a starting point, not as a recommendation. A lane lands at
most 720 transactions an hour, each at most that cap: the failures measured cost 0.04 to 0.07 XLM, about 50 XLM an hour at that rate, under
the budget, so set it lower to stop failing jobs inside the hour. The floor compares the account that pays, under a fee bump the fee account alone (owner ruling 2026-11-01). `call`
jobs and a plain `signed_op` that is no token payment stop at `breaker.call_budget_pct` of the budget (default 50, owner decisions
2026-11-01 and 2026-11-02) and everything else runs to all of it, free `ua_metatx` jobs included, so those can stop a payment until the
window ends. `ua_metatx` on a mandate needs `params.mandate_wasm_hashes` (unset, none runs) and names a registered token. A landed failure counts against
the budget (`FAILED` Soroban transactions are billed): the breaker opens at the budget and no later job is claimed, while a
job in flight is still followed to its report. When `tx_fee` cannot read a landed transaction's fee, the budget misses it:
that is a warning in the log and `scaas_fee_unread_total{chain,lane}`, never a guessed fee, and `ScaasFeeUnread` alerts on an increase.

Measurement:

| What | Where | Unit |
|---|---|---|
| Cost per job | `job.cost_native` (+ `gas_used`, `gas_price`) at `mined`/`reverted`; gap-fillers charged to the expired job (`expired_after_sign`), or for adopted nonces to namespace `~lane` | smallest native unit ([sponsorship.md#budgets](sponsorship.md#budgets) per family) |
| Cost per namespace / token / lane; fees earned | counters above; `usage_day` | native; token base units |
| Sponsored cost | `sponsor_usage`, `scaas_sponsor_*` | native |
| Lane balance and floor | `scaas_relayer_balance`, `scaas_relayer_balance_floor` | native |

`usage_day` is upserted (read, add in code, write) inside the terminal-transition transaction; purged after 400 d. A
lost race (`consumed`) after broadcast is booked with its measured cost.

Monthly report: `scaas-node report usage --from 2026-10-01 --to 2026-11-01 --prices prices.csv --format csv`, or the
admin route `GET /v1/admin/usage` without conversion. `prices.csv`: `date,chain_key,asset,price,currency,source`
(`asset` = `native` or a token address); a missing price leaves the converted cells empty and lists the gap, never
interpolates.

| Field | Source |
|---|---|
| period, `store_id`, node version; per chain family, profile | report run, config |
| per (chain, namespace, token, sponsor policy): jobs by outcome, `gas_used`, `cost_native` | `usage_day` |
| native and token prices with source; `cost_reporting`, `fees_reporting` | price file |
| **relayer margin / W3B-06** = `fees_reporting − cost_reporting` per chain (may be negative, [mesh.md#rewards](mesh.md#rewards)) | computed |
| cost per mined job, per consumed job | computed |
| sponsor utilisation: Σ spent ÷ Σ daily budget, days at budget, rejects by reason | `sponsor_usage`, `scaas_sponsor_jobs_total` |
| **W3B-03** = max hourly spend ÷ `gas_budget_per_hour` per lane; breaker-open minutes | Prometheus, lane cost |
| refills and fixed costs (infrastructure, RPC plans, audits); break-even | operator inputs; computed |

Per-business-document allocation stays with the client from the jobs-feed cost fields: gas of every finalized job is
converted to the deployment's reporting currency at the transaction time and allocated to the business document
(`entryRef` → invoice/order); the node report is the operator's view, including doors no client books.

Budget alarms:

| Budget | Owner | Alarm | Enforcement |
|---|---|---|---|
| Lane gas per hour (`gas_budget_per_hour`) | node operator's finance owner | `ScaasBreakerOpen` (`gas_budget`) | breaker (BUILT) |
| Lane float / runway | node operator | `ScaasLaneRunwayLow` (< 4 h), `…Critical` (< 1 h); `ScaasFeeAccountRunwayLow`, `…Critical` on a chain with `fee_bump_lane` | `balance_floor` breaker |
| Sponsor daily budget | sponsor account owner | `ScaasSponsorBudgetLow` (< 20 %), `…Exhausted` | sponsor budgets |
| Namespace monthly cost | tenant's finance owner | `ScaasNamespaceBudget90` | none (report + `max_live_jobs`) |

Other FinOps facts: per namespace `max_live_jobs`; sponsorship budgets per policy row (day budget and hour / payer-hour
counts taken at accept and released if the job ends before broadcast; `min_valid_secs` default 120; a policy caps a
tenant's spend only with `on_exhausted = reject` — `unsponsored` on a client namespace books to the namespace, is marked
`sponsor_fallback` on the jobs feed and needs an audited `fallback_to_namespace`). **Float:** each lane holds gas float
for ~50 transactions; refill from treasury when below 30 % of target; the `balance_floor` breaker stops a lane at the
floor. Auto-refill is PLANNED; today an operator refills. **Indicative fixed costs** (an estimate, not re-estimated for
all families): infrastructure ≈ $480–830 per month in year 1; minimum configuration ≈ $620 per month; a third-party audit
of all contract families is the largest one-off cost ([runbooks.md#production-gates](runbooks.md#production-gates)).
**Break-even** of independent relayers: [mesh.md#rewards](mesh.md#rewards).

## <a id="capacity"></a>12. Capacity

<a id="capacity"></a><a id="NODE-OPS-0013"></a>**NODE-OPS-0013** — **Capacity rating and label caps**: ≤ 16 chains, ≤ 8
lanes per chain, ≤ 32 namespaces, ≤ 64 registered tokens per chain, ≤ 256 watched wrapper legs per node (`/metrics` ≤
~13 000 series / ~1.5 MiB at the caps, ~2 500 series typical; formula below); `Config::validate` and the admin routes
refuse more (`422 LIMIT`). An unbounded label is an outage of the monitoring, found at 3 a.m.; the caps are constants.

Reference hardware class **H1**: one host, 8 vCPU, 24 GiB RAM, NVMe SSD, shared with an ERP stack and its database. All
figures are estimates to be **measured** by a load test run alone.

| Resource | Budget / limit | Reason |
|---|---|---|
| Node RSS | ≤ 256 MiB without gossip; + 64 MiB with gossip at 50 peers ([NODE-GSP-0014](gossip.md#NODE-GSP-0014)) | leaves the ERP its memory; alert at 2× |
| Node CPU | < 1 core sustained at the rated load | k256 signing ≈ 0.1 ms, JCS + SHA-256, JSON; gossip < 5 % of a core |
| Store journal transactions (SQLite, `synchronous = FULL`) | ≤ ~300/s (fsync ≈ 1–3 ms, one connection) | each job ≈ 5–7 transactions over its life |
| **Rated throughput per node** | **10 jobs/s** for hours (alert at 70 %) | ⅕ of the store ceiling |
| **Rated daily volume** | ≈ 270 000 jobs/day at 30 d retention (store ≈ 20 GB at ≈ 2.5 KB per job across `job`, `job_event`, `feed_item`) | keeps the restore RTO and backup sizes; above it, lower `job_retention_secs` (≥ `valid_until` + 1 d) or accept a longer RTO |
| PG/MySQL store | ≈ SQLite figures **at ≤ 1 ms RTT**; ≈ 5 jobs/s at 5 ms (≈ 6 statements per transaction, serialized on the fencing row) | store backends |
| EVM lane | ≤ 16 txs in flight (typical per-account pending-slot limit) ⇒ Gnosis ≈ 3 tx/s per lane | the mempool is the limit |
| Generic lanes (one tx in flight) | ≈ 1 ÷ `include`: Sui ~2/s, Aptos ~1/s, Solana ~1/s, Hedera ~0.3/s, Cosmos/Soroban ~0.15/s, GRAM ~0.1/s per lane | lanes = target rate ÷ per-lane rate (≤ 8) |
| Job API / gateway | 20 POST rps (burst 40), 10 GET rps per key; batch ≤ 50; pages ≤ 500 / 1 MiB; ≤ 4 long-polls per key / `MAX_INFLIGHT` 64, body 64 KiB (a job submission 1.25 MiB, [NODE-GW-0008](gateway.md#NODE-GW-0008)) | [job-api.md#errors](job-api.md#errors) |
| Label caps | ≤ 16 chains, ≤ 8 lanes per chain, ≤ 32 namespaces, ≤ 64 tokens per chain, ≤ 256 watched wrapper legs | [NODE-OPS-0013](#NODE-OPS-0013) |
| `/metrics` | series ≈ C·(9N + 6 + 102 + 14L + 4E + 2T) + C·N + W + ~1 500 (HTTP, admin, mesh, store) ⇒ ≈ 13 000 at the caps (C 16, N 32, L 8, E 4, T 64, W 256), ≈ 2 500 typical (C 4, N 4, L 4, E 2, T 8) | `scaas_relay_jobs` (9N per chain) dominates; scrape 15 s |

Above the rated load: a second node on **different chains**, not a bigger store.

**Lane gas cap for post-quantum signers.** A lane's `max_gas_per_tx` defaults to 3,000,000 (`config.rs`), enough for classical
signers only. Each SCaaS input of a job verifies its signer's signature once, at the kind's verify cap
([CTR-DEX-0026](../contracts/dex.md#CTR-DEX-0026): `mldsa65` 5,950,000), so a lane that serves PQ signers needs a higher cap: an
`mldsa65`-signed liquidity order with two SCaaS inputs measured 12,143,505 regular gas, plus 979,200 EIP-8037 state gas
(`smartcontracts/evm/runs/2026-11-10-ua-mtx-liquidity/summary.txt`). Set the cap to at least the largest job the lane accepts
(regular + state gas under Amsterdam; regular stays ≤ 2^24, [submit-lanes.md#amsterdam-gas](submit-lanes.md#amsterdam-gas)).
Below it the node refuses the job before it sends anything: `LIQUIDITY_TOO_LARGE` for a liquidity plan
([NODE-DEX-0019](dex-venue.md#NODE-DEX-0019)), a gas refusal for any other job. `node.example.toml` carries the same note.

## 13. Post-quantum Zether chains

<a id="pqz"></a>Operator recommendations for a chain that runs post-quantum Zether tokens
([contracts/pq-zero-knowledge.md](../contracts/pq-zero-knowledge.md)):

- Chain profile flag `pqz = { registry = "0x…", tokens = ["0x…"] }`; a start-up probe
  `has_pqz_precompile` (the chain binding first; SPECIFIED, not built: the node has no such probe today) — on a chain that fails it
  the node refuses the jobs of its `PRECOMPILE` PQZ tokens only. An `OFFCHAIN` token
  ([CTR-PQZ-0027](../contracts/pq-zero-knowledge.md#CTR-PQZ-0027)) never calls the precompile and its jobs are never refused for a
  missing one (owner O1, 2026-11-06); BUILT: the node never reads the precompile for an `OFFCHAIN` job
  (`offchain_job_not_refused_without_precompile`). The node checks the `chain_uid` derived from the RPC's block 0 hash and the chain id
  ([NET-ALL-0022](../networks/README.md#NET-ALL-0022), BUILT 2026-12-02) `==` `[[chains]] chain_uid` `==` `registry.chainUid()`
  `==` each token's `chainUid`, and refuses a mismatch (the node
  chain binding, [gateway.md#chain-binding](gateway.md#chain-binding)): the chain id 22779 alone does not identify our
  chain.
- Job kinds ([job-api.md#post-v1jobs](job-api.md#post-v1jobs)): envelope ops use the **existing** `metatx` (v1) and
  `ua_metatx` (v3) jobs, with the node-computed digest over the token's domain, idempotency and lanes unchanged; the
  token row has `kind = pqz`. Job kind `pqz_call` is for **direct open calls** only: `{chain, contract, selector ∈
  {mtxConfidentialTransfer, mtxUnshield, mtxRollOver}, calldata}` (direct `mtxShield` moves the caller's public units into the pool and `mtxWrapShield` pulls the caller's underlying, so neither is a node
  job; `mtxRollOver` is also an allowlisted envelope op (a relayed `metatx` job, outer fee may be 0, owner 2026-10-20); with the multi-recipient transfer, P6-ANON, `mtxConfidentialTransfer*` is op 7 with M ≥ 1 recipients and the single-recipient
  `mtxConfidentialTransferSingle*` (op 1) joins the set, each with its `Compact` variant; `NoBundle` is retired on PQZ and on Zether (review C0-3)). For all: the contract must be a configured PQZ token; pre-simulation by `eth_estimateGas` on a
  **follower**, never the signer (fails ⇒ job rejected, no gas spent; op 7 is pre-simulated the same way); `max_gas_per_tx = 64_000_000` on the SCaaS testnet (Amsterdam,
  2026-10-22: the cap is on regular + state gas; op 1 needs ≈ 41.7–43.4 M with ≈ 32.8 M of EIP-8037 state gas, Task 7b,
  +20 % ≈ 52 M; 16,000,000 before Amsterdam; the default 3,000,000 already rejects classical Zether transfers at 3.36 M;
  regular gas stays ≤ 2^24 and the block gas limit is read from the chain, [submit-lanes.md#amsterdam-gas](submit-lanes.md#amsterdam-gas)); never batched (`PqzToken` has no
  `mtxBatch`). A job submission's gateway body limit is 1.25 MiB on every chain
  ([NODE-GW-0008](gateway.md#NODE-GW-0008); a v3 transfer job is ≈ 170 KB as hex); every other gateway route's stays 64 KiB. **Checked for op 7 (P6-ANON S9, 2026-10-16) — all unchanged**, against the largest
  call of each id within 16 M gas [estimate: measured proof sizes, precompile gas scaled from the live op 1 rows,
  `pqz-core/pqzl/params/anon/s9_limits.py`]: PQZL M = 8 + 16 inline credits 383,108 B of calldata, ≈ 14.6 M gas; PQZH M = 4
  + 10 inline 440,356 B, ≈ 15.9 M (floor-bound; 11 inline need 16.4 M, over this cap, under EIP-7825's 16,777,216). As
  hex the largest job is ≈ 0.88 MB (≈ 0.92 MB at 11 inline), under 1 MiB (1.19×). No inline credit: PQZL M = 8 ≈ 10.4
  M, PQZH M = 4 ≈ 10.7 M; ≥ 5 such calls per 80 M block. *Under Amsterdam (SCaaS testnet since 2026-10-21) these
  figures are history: a transaction carries at most 261,909 calldata bytes (EIP-7976 floor 15,000 + 64 per byte ≤
  2^24, regular gas), so the 383 KB / 440 KB calls above cannot be sent at all and the node refuses them before
  simulating; every op that stores an SSTORE2 blob adds ≈ 25.6–31.8 M of state gas
  ([gas impact](../../pqz-core/nethermind/runs/2026-10-21-glamsterdam-gas-impact.md)).*
- Optional rollover keeper: per configured PQZ token, when an account has ≥ 16 unrolled credits **older than
  `KEEPER_AGE = 24` blocks** (2 min) and the chain is idle, submit `mtxRollOver` of those old credits only, with
  ciphertexts from logs (anyone may; it is harmless). A proof in flight chose `p ≥` every credit older than its own
  state read, so the keeper never pushes `rolled` more than 16 past it. Clients prove at `p = pendingCount` and, on
  `InlineTooFar`, refresh state and re-prove once. *Since plan 5h (docs sync 2026-10-20) the contract enforces `ROLL_AGE = 5`
  blocks per rolled entry and `mtxRollOver(ua, n)` (`n ≤ ROLL_MAX`, the set's: 80 / 64 / 48 / 32 since the three-key round, 96 / 80 / 64 / 32 before, at `n2048-kmax1024` / `n2304-kmax4096` / `n2560-kmax16384` / `n2816-kmax65536`, plan 5h Task 8d part 2b) reads the entries from state, with no ciphertexts from logs
  and no 16-credit batch; the keeper policy and its numbers above are to be updated in the node task that follows part A
  ([CTR-PQZ-0008](../contracts/pq-zero-knowledge.md#CTR-PQZ-0008)).*
- **P6i, multi-recipient transfer (op 7, P6-ANON; SPECIFIED):**
  - Indexer: normalizes `ConfidentialTransferMulti(entryRef, fromUA, beneficiary, fee, sendCounter, recipients, mode, blob)` (M = `recipients.length`) and its M per-leg
    `Credited(ua, index, entryRef)` (`ConfidentialTransfer` + one `Credited` for op 1, as today). Leg j's credit ciphertext is
    `u_{⌊j/4⌋} ‖ v_j` sliced from `out` (`out = u_0 … u_{G−1} ‖ v_0 … v_{M−1} ‖ v_f ‖ [v_{a,0} … v_{a,M−1}]`,
    `G = ⌈M/4⌉`); legs are matched by log order (P6g emits the `Credited`s in leg order), and the indexer checks
    `keccak256` of the matched UAs (32-byte words in leg order) `== recipientsHash` and each
    `keccak256(u_{g(j)} ‖ v_j)` against the pending slot it rebuilds; a mismatch is an integrity alert
    ([NODE-OPS-0012](#NODE-OPS-0012)), never a silent skip. Decoy legs (`Enc(0)`) are indistinguishable and indexed like
    real ones.
  - Keeper: the age-gated rule above, unchanged, over **every** credit including decoy ones (it cannot tell them
    apart): same `KEEPER_AGE = 24`, ≥ 16 old credits, idle chain, funded from the same lane budget as other roll-overs.
    Load: a transfer with M legs adds M credits, so up to M later roll-over shares (≈ 0.55 M gas per credit, ≈ 8.9 M
    per 16): PQZL M = 8 ≈ 4.4 M of keeper gas per transfer, PQZH M = 4 ≈ 2.2 M [estimate]; series
    `scaas_gas_cost_native_total{namespace}` ([NODE-OPS-0011](#NODE-OPS-0011)) carries it.
  - `pqz_call` pre-simulates op 7 on the follower like op 1 (above); the limits above already cover the largest op 7
    call of each id.
- **The PQZ node** (P6f, [chain integration](../contracts/pq-zero-knowledge.md#chain-integration)): image
  `scaas/nethermind-pqz:1.39.0-pqz1`; `config.json` `TxPool.MaxTxSize` 1,048,576 at P6f, 2,097,152 (2 MiB) on both SCaaS testnet nodes since 2026-10-31 ([NET-EVM-0010](../networks/evm.md#NET-EVM-0010)) (a PQZH transfer is 345,221 B with
  framing; the largest op 7 transaction within 16 M gas ≈ 440 KB, 2.38× under it, S9; the follower proxy's
  `client_max_body_size` 2 MiB takes its hex raw transaction, ≈ 0.88 MB) and `Blocks.TargetBlockGasLimit` 80,000,000 (Clique moves the limit ≈ 0.1 % per block: 16.78 M → 80 M in
  ≈ 1,600 blocks ≈ 2.2 h; 200,000,000 since the Amsterdam reset of 2026-10-21, and the genesis `gasLimit` 200 M
  (`0xbebc200`, `chain/patch-chainspec.py --testnet-reset`) since the reset of 2026-10-22, so no ramp; a relayer never assumes
  this limit: it reads the block gas limit from the chain); the chainspec carries `engine.Pqz`. Health after any start: the log line `PQZ-START`
  (library SHA-256 = the image label `scaas.pqz.ffi.sha256`, self-test hash `d6c01fbc…6f68d` (images `2.2.0-pqz5` / `2.2.0-pqz6` / `2.2.0-pqz7`, set `n2304-kmax4096`; `23d7a1db…c97c0` on `2.2.0-pqz4`, `ed910a2c…d205` before), the schedules, the
  addresses), no `PQZ-REFUSE`. A node fault (D4: arena, worker) logs `PQZ-NODE-FAULT` and **exits with code 120**: the
  block in progress is never sealed, nothing is marked invalid, and a restart re-processes it; exit 134 with the line `PQZ-NODE-FAULT
  exit watchdog …` is the same fault ended by the exit watchdog: treat it as 120
  ([CTR-PQZ-0010](../contracts/pq-zero-knowledge.md#CTR-PQZ-0010) holds the bound and the codes); keep core dumps off on the
  sealer (`ulimit -c 0`, no `DOTNET_DbgEnableMiniDump`): a FailFast dump would hold the signer key; `PQZ-INPUT-PANIC` is an
  input-caused panic answered `…00` (should never appear). `pqz-core/nethermind/chain/watch.sh <container> <rpc>
  [since]` prints the head (height, age, `gasLimit`), the container state and last exit code and counts those tags; run
  it from cron or by hand. Since 2026-10-31 every SCaaS testnet service runs `restart: unless-stopped` (owner ruling, NET-EVM-0010): Docker
  restarts the node after exit 120; a fault caused by a pooled transaction can loop (the RPC node gossips it again), so
  `watch.sh` prints `restarts=` and warns when it is not 0, and the operator stops the sealer and drops the transaction. Clients price transactions at least `baseFee + 1` ([evm.md](../networks/evm.md#private-chain)).
- The node never holds a PQZ secret or an ML-DSA key of a user (as for classical Zether: "the node never needs the
  confidential key"); it holds no envelope key either — envelopes arrive signed — nor a PQZ verifier key: it carries or fetches
  verdicts and never signs one ([NODE-JOB-0022](job-api.md#NODE-JOB-0022)).
- Indexer: `MetaTransactionExecuted`, `UAMetaTransactionExecuted`, `Transfer` and `UATransfer` of a PQZ token are
  normalized like any meta token's, beside the `Pqz*` events.
- Not on the mesh, exactly as classical Zether: the bus never exports a `metatx` or `ua_metatx` intent naming a PQZ
  token, and the SCaaS testnet is private anyway.

- <a id="pqz-verifier"></a>**The PQZ verifier (off-chain) is a separately operated trust role, never this node** (group 3f;
  node side **BUILT**, T47 `75ddccc4`…`062133b6`; the reference service `scaas-pqz-verifier` **BUILT**, T48 `06e11d23`,
  `5d4a2780`; [CTR-PQZ-0027…0030](../contracts/pq-zero-knowledge.md#pqz-verifier-mode)). A token in `OFFCHAIN` mode names a verifier UA
  whose signature makes its proofs valid; whoever holds that key can approve a false proof up to the token's maximum loss. It is
  its own process, operator, key custody and resource limits (`scaas-pqz-verifier` is its own crate and binary, never linked into
  `scaas-node`; anyone may run another that keeps this contract). It **decrypts nothing**: it verifies public statements and proofs
  and reads chain state, holds no PQZ secret and no ciphertext of anyone ([ARCH-POS-0013](../decisions/ARCH-POS-0013.md)); its keystore
  is named in its own config, never a lane key; a k-of-n `msig` of derived keys held by separate parties is recommended (who
  collects the member signatures of one verdict is not specified yet). **UNAUDITED.** **Kept proofs of tokens whose
  transactions may carry the hash alone** (BUILT, UNAUDITED, [VS-0081](../superpowers/specs/2026-11-30-pqz-verifier-service.md#VS-0081)):
  size `keep_proofs_bytes` to the landings expected in the stated keep time × the item size (up to 431,232 B an item), per
  token within its share; the service has no metrics door: each hour it writes to its log the bytes used per token and for unlanded items
  against their shares, with a warning from 80 % of a share, and
  an operator alerts on that line before a share is full, since a full share means verdicts with `kept: false`, never a stopped token.
  **What a lost kept proof costs** ([CTR-PQZ-0082](../contracts/pq-zero-knowledge.md#CTR-PQZ-0082)): where the landing carried the hash alone the chain has no copy,
  so with the proof go the second auditor's reader of that payment (an own-key token without the opening), the auditor's reading of
  that pool link, and, for an `msig` account whose own part has a wrong tag, that key version, which can never spend again. The file `record_store` is the only copy the service has: back it up as often as the loss of the landings
  since the last copy is acceptable, and keep the copies for the stated keep time. The other source is the holder's own copy, which
  the client keeps and can hand over again after the landing (`POST /v1/pqz-kept-proof`); nothing else restores a lost proof.

```toml
[pqz_verifier]
endpoints = ["https://pqz-verifier.example.org"]   # asked in order; URLs only, no secret
refuse_shield_when_unserved = false                # opt-in
# timeout_ms = 5000            # one endpoint's whole request; one that does not answer (or a 5xx) rests max(10 s, 4 x timeout_ms); set it above the verifier's normal verdict time with a margin: a slow answer rests nothing and costs that long per job (submit-lanes.md)
# max_response_bytes = 262144  # read in chunks, a longer answer is no answer
# valid_margin_secs = 30       # a verdict expiring sooner is re-fetched
# stores = []   # SPECIFIED, not built (the node refuses the key at start until it is): asked after `endpoints`, in order: [{ adapter = "http", url = "https://…" }]; names and URLs only, no secret
```

  A node without `endpoints` and `stores` sends no `OFFCHAIN` debit that came without a verdict and keeps its job
  `queued` to its deadline ([NODE-JOB-0022](job-api.md#NODE-JOB-0022)); its gateway door refuses such an operation at
  once. On the legacy pull path such rows can hide the chain's other jobs: name a verdict source.

  - **Request** `POST <endpoint>/v1/pqz-verdict`, JSON, named fields only (a struct given as an array, or a `null` in place of an
    absent field, is `BAD_REQUEST`): `{token, chainId (a number), op: {entry, args, binding,
    amount?, recipient?, unwrap?}, statement, proof, pqzVerifierEpoch}`; `op.args` the entry's argument struct (uints up to 64 bits
    as numbers, wider ones decimal strings, bytes hex), `amount` / `recipient` for `mtxUnshield`, `unwrap` for
    `mtxUnshieldUnwrap`, `binding` the envelope binding the token gave; `statement` and `proof` hex as the node rebuilt them.
    `op.args` repeats the ciphertext parts the statement carries, so the body is up to about twice the statement plus the proof.
  - **Answer**: a 2xx JSON `{pqzVerdict: {…}, pqzVerdictSig: {keyData, signature, members}}`, for a token whose transactions may carry
    the proof's hash alone also `kept` and, where it is false, `keptReason`, last and unsigned (the node's jobs carry the proof); the node reads only
    `pqzVerdict.pqzVerifierEpoch`, `pqzVerdict.validUntil` and the signature, and rebuilds the rest. A non-2xx (a named refusal), a
    body above `max_response_bytes`, a timeout, a decode failure or a `UASig` past the bound is no answer.
  - **The verifier's own duties** (T48): release address → set; the statement's length one of the set's `STMT_*`, its word 32 the
    token's PQZL id; `pqz-offchain`'s `verify_offchain` (the precompile's verifiers, and `PQZL_SPLIT_ID` and `PQZL_TAX_SPLIT_ID`,
    which the precompile never serves); the statement rebuilt from the token's state and compared; every key named passes
    [CTR-PQZ-0030](../contracts/pq-zero-knowledge.md#CTR-PQZ-0030)'s checks; signs only a valid proof, `validUntil` short (minutes),
    the token's current epoch, every signature logged with `token`, `statementHash`, `proofHash`; a refusal is a named JSON error,
    never a signature; a bounded queue, concurrency and per-client rate limits. The taxed payment `mtxConfidentialPayWithTax` is
    admitted by the same request with its own lengths and tax id, a taxed entry's disclosure by its record (BUILT in the reference
    service, UNAUDITED; [the rule](../contracts/pq-zero-knowledge.md#pqz-verifier-tax)). Group 3t
    ([CTR-PQZ-0036](../contracts/pq-zero-knowledge.md#CTR-PQZ-0036); BUILT, `tests/service.rs` `refuses_stale_fee_word`): after the
    view call and before the byte compare, the request's statement word 256 must equal the view's (one source), else
    `FEE_WORD_MISMATCH` with its three terms (`confidentialFee()`, `pqzVerifyConfig().verifierFee`, `M·d`); the fee is the token's,
    not the service's policy. A fee change between the config read and the view call gives `STATEMENT_MISMATCH` or
    `FEE_WORD_MISMATCH`, never a wrong signature (the verdict binds the statement's hash).
  - **The reference service's configuration and refusals** (`scaas-pqz-verifier`, Fable C-1…C-6 on branch
    `ua-mtx-fix-verifier`; [pqz-verifier.example.toml](../../scaas-pqz-verifier/pqz-verifier.example.toml), names and paths
    only, no secret): `rpc_urls` (one or more, asked in order; one request's reads from one node at one block, the next node
    only when one does not answer within 10 s or answers an error that is not a revert,
    [ARCH-POS-0015](../decisions/ARCH-POS-0015.md) by failover; **under `rpc_policy = "failover"` (the default) every endpoint must be a
    node the verifier's operator trusts**; under `rpc_policy = "strict_majority"` (two endpoints or more;
    [CLI-RPC-0012](../clients/scaas-rpc.md#CLI-RPC-0012), BUILT) every read of a request is agreed by ⌊n/2⌋ + 1 endpoints at one
    block by hash before the proof is checked, and the operator trusts that fewer than ⌊n/2⌋ + 1 lie together (`n = 2` detects
    one liar, tolerates no failure; tolerance of one needs `n ≥ 3`); that reads-first path costs up to the key count (at most
    9) × about 7 reads per key × `n` before `VERDICT_ZERO`, bounded by `concurrency`, `queue` and `rate_per_minute`, sized for
    it by the operator who turns it on; no majority is `RPC_NO_MAJORITY` (503); owner ruling 2026-11-11 ([decisions.md](../decisions.md)
    CTR-PQZ-0029 Change): the option is deferred to the shared `scaas-rpc` crate (TODO 8b), the block is pinned by number not
    hash (R-6, deferred with it), and a lying RPC could pass a key check (§6, CTR-PQZ-0030: the key record, its stored `pqzPop` bytes, `keyOwner`) that `OFFCHAIN` tokens trust the verifier for), `chain_id` (required; every endpoint must answer it at start or
    the service does not start), `chain_uid`, `registry` and `registry_generation` (1 to 16, [CTR-UA-0070](../contracts/accounts.md#CTR-UA-0070); at start the registry's
    `chainUid()` and `generation()` on every endpoint must equal them): the one chain and registry it serves, and the only inputs of the `UAAuth` digest it signs (never a hash read from the
    chain). Since the lean routes' step 2 ([VS-0019](../superpowers/specs/2026-11-30-pqz-verifier-service.md#VS-0019)) six more
    keys are required, without a default: `entries` (what the service answers), `valid_max_secs` (60 to 3,600), `sig_max` (at
    least 7,856), `record_store` (the signer's SQLite file, on a disk that outlives the process, the same file for every endpoint
    of one signer), `key_claims_max` (how many PQZ keys that store holds: at the bound a request that names a new key is
    `KEY_RECORD_FULL`, a restart frees nothing, the operator raises it) and `list_max` (how many request rows of one listing of a
    mailbox store are read); a configuration without them does not start. A mailbox is an option: a table `[mailbox.<name>]` a
    store, the one adapter built `dir` (a directory local processes share), each store polled `poll_ms` (default 2,000) after its
    last pass ended. What the signer keeps by default, public keys and checked proofs, is bounded by `keep_keys_bytes` and
    `keep_proofs_bytes` ([VS-0027](../superpowers/specs/2026-11-30-pqz-verifier-service.md#VS-0027)). New refusals: `FOREIGN_REGISTRY` and `FOREIGN_CHAIN_UID` (the token's code names another registry or `chainUid`),
    `BODY_TIMEOUT` (408: the body not read within 15 s; read before a queue place is taken), `KEY_RECORD_FULL` (503: the
    in-memory key ownership record holds 2^18 keys; a restart empties it).
    <a id="pqz-verifier-auditor-refusals"></a>**A payment that names its auditor** (ABS-0001, ABS-0007; BUILT, `tests/service.rs`
    `named_auditor_refusals`; UNAUDITED) has two refusals of its own, both 422 before any proof is run, `detail` the contract's error:
    `AUDITOR_REFUSED` (`AuditorNotListed`, `AuditorNotAssigned`) is not final: ask again, the list or the assignment may flip back;
    `AUDITOR_KEY_MOVED` (`AuditorKeyMoved`) is final when `signedVersion` is below `currentVersion` (sign again), and is asked again
    when it is above. The node's lane has the same two classes ([the table](submit-lanes.md#NODE-LANE-0009)). An auditor whose key
    is not usable (`AccountNotRegistered`) and an auditor that is a party of the payment stay `STATEMENT_VIEW_REVERTED`. **Update
    the service together with the token's auditor list**: a service from before it checks the key of the token's shared
    `auditorUA()` and refuses every payment that names an auditor of the list (`KEY_MISMATCH`).
  - **Paid on the token** (group 3t): an `OFFCHAIN` token with `verifierFee ≠ 0` pays the verifier UA `verifierFee ·
    shieldScale` per debit from `SHIELD_POOL`: a native verifier's ERC-20 balance, a derived one's UA-ledger balance (its first
    payout creates the slot); the verifier spends it with its own key, as any holder. An operator's price floor is not specified. Open (owner): the request body limit (built
    1,244,672 B against the spec formula's 722,688 B), how JSON depth is counted, whether the key-ownership record persists across
    restarts.
  - **Served**, for the shield switch: some endpoint answers 2xx to the probe `POST <endpoint>/v1/pqz-verdict/probe {token,
    chainId}` (a fixed probe statement; the reference service answers it only for an `OFFCHAIN` token naming it); one probe per
    shield job. The check before a verifier transfer is proposed asks the proposed `next` with `proposal: true`, answered while
    the token still names another verifier or none. With
    `refuse_shield_when_unserved = true`, shield and wrap-shield jobs (`UAShield`, `WrapShield` on a PQZ token) into an `OFFCHAIN`
    token whose verifier is revoked (`pqzVerifyConfig().verifier == 0`) or that no endpoint serves (none configured counts as
    unserved) are refused `PQZ_VERIFIER_UNREACHABLE`, for every consumer; a probe that does not get through while none serves
    is `PQZ_VERIFIER_PROBE_UNREAD`, back in the queue.
- **`OFFCHAIN` token health** (BUILT, T47; the token view SPECIFIED): per `OFFCHAIN` token the indexer keeps
  `pqz_last_verdict_at`, the epoch, the revoked state and (group 3t) `pqz_verifier_fee` ([indexer-feeds.md](indexer-feeds.md#pqz-verifier-rows)). Alerts:
  `PqzVerifierProposed` (with `eta`), `PqzVerifierRevoked` and `VerifierFeeProposed` (with `eta`) are feed rows with `alert: true`;
  no metric yet. **Operator note** (group 3t): a `ConfidentialTransfer*.fee` is the whole fee word, `txFee + verifierFee + M·d`.

## <a id="operator-notes"></a>14. Operator notes, branch `ua-mtx-merge`

Status: each row names its own status. One note per job-shape or config change of the round (AGENTS.md: a consumer on an old shape
must be told, never left to go `dead` silently); an old shape is refused by name. Nothing is live with value: every chain is test
only. **UNAUDITED.**

| Change | Who acts | What to do |
|---|---|---|
| The `ua*` / `mtx*` merge (BUILT, [CTR-MTX-0030](../contracts/metatx.md#CTR-MTX-0030)): one signed entry per operation, `mtx<Op>` on ids with `UASig`; the address token forms and the `ua<Op>` names are gone. A token transfer or payment is a `ua_metatx` job (`{op}` with `auth`, or `{token, struct: "transfer", m, auth}`); a `metatx` job's `MetaTransfer` is refused `OP_KIND_MISMATCH` by name ([job-api.md](job-api.md#named-entries)) | EVM job producers, clients | build the merged entries; ids as `bytes32` (a native address zero-padded); an old shape is refused by name, never silently `dead` |
| The gateway's token doors: `/v1/op` takes the merged entries with `auth`, `/v1/ua-metatx` a `UAMetaTransfer`, `/v1/metatx` refuses a token or a mandate wallet by name (BUILT, [gateway.md](gateway.md#routes)) | wallets, partners on door A | move to `/v1/op` or `/v1/ua-metatx` |
| The DEX: a SCaaS token's order is a `UATradeOrder` (shape 1) signed in `auth`, an outside token's a `TradeOrder` (shape 0); the cancels are `CancelUAOrder` / `CancelUAWrapOrder` on a token (BUILT, [CTR-DEX-0026](../contracts/dex.md#CTR-DEX-0026)); the other form is `LEG_SHAPE` | DEX clients, the public DEX API | sign the shape of the sell token's kind |
| The mesh's EVM token body is `evm.ua_meta_tx` + `auth` under `scaas-intent/1.3`, for a native `from` (BUILT, [NODE-MESH-0018](mesh.md#NODE-MESH-0018)); a derived `from` is `DERIVED_FROM_UNSUPPORTED` | mesh peers | upgrade the node; a 1.2-only peer ignores the 1.3 envelopes |
| A derived signer of a cancel (`mtxCancelNonce`) signs the named purpose of every named operation (MD-5) | wallets, `clientkeys` / `ua-rs` | re-sign old cancel signatures |
| The mandate wallets take the merged form: owner and delegate ids, the named entries as `ua_metatx` jobs, the flat builders and `mtxExecuteAsOwner(Raw)` gone (MD-11; new CREATE2 addresses, [mandates.md](../contracts/mandates.md#mandatewallet)) | wallet owners, deployers | redeploy; move the jobs to the named entries |
| Every PQZ proof-carrying entry ends with `PqzSignedVerdict pqzVerdict` (BUILT, T45): new selectors on kinds 4, 5, 12, 13, direct and signed | clients building PQZ calldata, node operators | update `clientkeys` / `ua-rs` and the node together; the token refuses the old selectors |
| PQZ jobs gain `args.pqz_verdict: {pqzVerifierEpoch, validUntil, auth}` (BUILT, [NODE-JOB-0022](job-api.md#NODE-JOB-0022)) | PQZ job producers | `OFFCHAIN` token: send it, or let the node fetch it; `PRECOMPILE` token: leave it out (`PQZ_VERDICT_NOT_EXPECTED`) |
| `ConfidentialConfig` gained `pqzVerifyMode`, `pqzVerifierUA`, `pqzVerifierFixed` (group 3f) and `proofStore` (group 3h); the `TokenConfig` encoding moved for every kind (BUILT) | token creators, the wizard | every kind sends the fields; non-PQZ kinds leave them 0 / false (`ConfigFieldForOtherKind(4)`); a PQZ creation states the mode and, for `OFFCHAIN`, the verifier and fixed or transferable, after showing the maximum loss |
| `[pqz_verifier] endpoints`, `refuse_shield_when_unserved` (BUILT, [above](#pqz-verifier)) | node operators | configure endpoints for the `OFFCHAIN` tokens served; the node signs nothing and holds no verifier key |
| The router's creations are rows (BUILT, [NODE-JOB-0026](job-api.md#NODE-JOB-0026), [NODE-JOB-0027](job-api.md#NODE-JOB-0027)): `mtxCreateToken` / `mtxCreateDex` with a named `config`; `mtxCreateInstance` with `init_call` bytes (at most 4,096) or a known class's named `config` (`PqChat`: `{owner}`, 0 or the creator), never both; refused by name `RELEASE_UNKNOWN`, `RELEASE_DEPRECATED`, `INSTANCE_CONFIG_UNKNOWN`, `INIT_CALL_TOO_LONG` | creators, wallets, job producers | send the struct's fields by name, never `initHash`; list the chain's router in `governance_routers` |
| `chain_uid` is derived (BUILT 2026-12-02 for EVM and Hedera, [NET-ALL-0022](../networks/README.md#NET-ALL-0022)): for every EVM and Hedera chain the value of `[[chains]] chain_uid`, of the PQZ verifier's `chain_uid` and of the gateway's `chain_uid` field becomes `keccak256("scaas.chain-uid.v1" ‖ block 0 hash ‖ uint256(chain id))`; a profile that keeps the raw hash is refused by name (`CHAIN_UID_RAW` for a listed chain, else the lane does not start, with a text that says the pin is the raw block 0 hash) | node operators, verifier operators, consumers that compare the gateway's `chain_uid` with a block 0 they read | take the word from the chain's book or `chain-uids.json` (`python3 -I script/deploybook.py chain-uid <genesisHash> <chainId>`); a consumer compares with the derived word, or with the EIP-712 `salt`; a Soroban, Solana, NEAR or Algorand chain profile's `chain_uid` (SDK profiles, and a node profile that sets one) changes too, to NET-ALL-0022's non-EVM word (`deploybook.py chain-uid-family <label> <identity hex>`, the identity as hex of its bytes; an unknown label or a wrong width is refused); so does a Sui, Cosmos, Aptos or GRAM SDK chain profile (BUILT 2026-12-03, plan T7b), which names its identity in `family_params` (Sui `genesis_checkpoint`; Cosmos `genesis` and `initial_height`; Aptos `chain_id`; GRAM `ton`'s `zero_state_root` and `zero_state_file`); a non-EVM SDK chain profile without them is refused |
| Chain reads per `[[chains]]` table (BUILT, Fable recheck 3, [submit-lanes.md](submit-lanes.md#rpc-failover)): `rpc_timeout_ms` (30 s) bounds each request (reads, each log span, the lane's nonce, fee, send, receipt), `rpc_simulate_timeout_ms` (120 s, unmeasured) each request of a simulation, 0 refused at start; a failover endpoint (the second `rpc_urls` entry onward) is used only on the chain's id and block 0, at or above the head the first endpoint gave, and none of its answers (a revert or a value) makes a job `dead` or an order `invalid` (`FAILOVER_ANSWER`, requeued; 503 at the gateway, DEX intake and cancels); no job goes `dead` on an unread chain or on a failover endpoint's answer, and an expiry is `dead` only after the first endpoint said the op did not land (the three expiry verdicts (`expired before submit`, `expired while stuck; nonce gap-filled`, `expired before inclusion`); a first endpoint's revert stays `dead` by design); a tracked job refused on a failover answer, or a tracked transaction that cannot be read, at a restart makes the node process exit (its supervisor restarts it; every chain and the gateway down meanwhile); `scaas_rpc_failover_answers_total` counts the reads failover endpoints answered (alert `ScaasRpcFailover`); an RPC that caps `eth_getLogs` below 500 blocks is given up for the PQZ log reads | node operators | raise `rpc_simulate_timeout_ms` if a PQZ or Zether simulation's error is the HTTP client's timeout (`simulate: … operation timed out`); repair the first endpoint when `FAILOVER_ANSWER` jobs pile up or the failover counter climbs; pin `chain_uid` so a failover endpoint can be checked while the first is down; list one endpoint with an `eth_getLogs` cap of at least 500 blocks |
| The PQZ verifier (off-chain) is a separate trust role (BUILT, T48) | whoever a token names as verifier | run `scaas-pqz-verifier` (or another implementation of its contract) apart from the node, its key in its own keystore |
| Alerts `PqzVerifierProposed`, `PqzVerifierRevoked`; per-token `pqz_last_verdict_at` (BUILT) | operators, wallets | watch a proposal before its `eta`; a revocation freezes the token's confidential balances until a new verifier is set |
| The verdict-less `verifyTransferAmount` reverts `PqzVerdictRequired()` on an `OFFCHAIN` token (BUILT, T45) | ERP reconciliation | use the verdict form, or `pqz-ffi` on `disclosureStatement` |
| `GovernanceRouter` gained `mtxPqzSetVerifier`, `mtxPqzCancelVerifier`, `mtxPqzRevokeVerifier` (3f) and `mtxSetProofStore` (3h) (BUILT); its CREATE2 address moved | deployers, node call tables | redeploy the router; the new address in the deployments JSON |
| PQZ gas pins moved: every `PRECOMPILE` debit carries the empty verdict (480 B, at most +30,720 gas at the EIP-7976 floor); at `n2048-kmax1024` a PQZH op 7 commit-reveal M = 4 without the auditor paid by an `mldsa65` UA no longer fits (M ≤ 3; the plain form neither, since the named auditor's words: [the known limit](../contracts/pq-zero-knowledge.md#pqzh-m4-limit)) | relayers quoting PQZ jobs | re-read the figures; the node reads gas from the chain |
| PQZ debit jobs name `ownTag` (`bytes32` hex) in `args` (BUILT, T63 `39fa296c`); the old shape is `BAD_PAYLOAD: args.args.ownTag: missing` | PQZ job producers | send `ownTag` ([job-api.md](job-api.md#pqz-owntag)); probe a token's release with `proofStore()` (answers from 3h) |
| A LOG token can hold a large debit under `PROOF_STORE_OVER_LANE_CAP` (BUILT, [NODE-JOB-0024](submit-lanes.md#NODE-JOB-0024)) until the issuer sets NONE or the job's `validUntil` passes | PQZ job producers, issuers | read the status; it is queued, never `dead` early |
| PQZ debits, rollovers and prepares name `keyVersion`; the registry's `setPqzKey` / `storePqzPop` take a version (BUILT, T55, [NODE-JOB-0023](job-api.md#NODE-JOB-0023)) | PQZ job producers, wallets | rotate a key on an operator change or a share holder leaving; in-flight credits to a rotating UA are refused by name (`PQZ_KEY_ROTATION_PENDING`, `PQZ_KEY_ROTATED`) and re-proved; a 60 M chain at `n2816-kmax65536` cannot rotate (spec KV-2) |
| A new contract kind `service` (BUILT, T79, [NODE-JOB-0025](job-api.md#NODE-JOB-0025)): `[[chains.services]] address, entries = [{entry, op_type}]` after every key of its `[[chains]]` table (`node.example.toml`); the lane stops on `SERVICE_ENTRIES_MISMATCH`; new `params.max_service_op_bytes` (default 2,048) | node operators, service payers | jobs `{kind: "ua_metatx", op: {entry, contract: "service", token: <service>, args: {op, pullToken, t, auth}}}`; in `t`, `mode` may be a JSON number, every other `uint` a decimal string; new refusals `SERVICE_ENTRIES_MISMATCH`, `SERVICE_PULL_SHAPE` (code 1–4 or `fee nonce`), `SERVICE_TOKEN_MISMATCH`; the gateway takes no service job |
| `meta.payNo` is a `0x` + 64-hex `bytes32` (absent = 0, none), no longer text (BUILT, plan T83 `ba280ade`): a text `payNo` is `BAD_PAYLOAD: meta.payNo: not 0x-hex`, a short one `not bytes32`; `PAY_NO_TOO_LONG` is gone. New `meta.save` (JSON bool, absent = false; with `payNo` 0 `PAY_META_SHAPE`; inside the commitment, so a differing `save` is `PAY_META_MISMATCH`); `max_pay_meta_bytes` (default 2,048) counts `body` only | pay job producers, ERPs | send `payNo` as `bytes32` (recommended a right-aligned UUIDv7, `clientkeys` `payNoFromUuid`); read the records with `paymentCount(payNo)` / `paymentsOf(payNo, offset, limit)` by `eth_call` (no node API) |
| `PaymentMeta(bytes32 indexed payId, bytes32 indexed payNo, bool save, uint16 schema, bytes body)` (topic 0 changed); the indexer's `PaymentSettled` row carries `pay_no` as 0x-hex 32 bytes (was text; all zero = none) and a new `meta_save` (BUILT) | feed consumers | change a text `pay_no` column or decode the hex |
| Pay selectors changed with the `PayMeta` tuple: `mtxPay`, `mtxPayWithPayeeFee`, `payWithFee`, `payWithFeeToUA`, `mtxPayWithTax`, `payWithTax`, `MandateWallet.payUnderMandate`, `mtxPayUnderMandate` (BUILT) | anyone hand-building calldata | build from named fields; the old tuple reaches no function |
| A taxed pay is the named entry `mtxPayWithTax` on kinds 8–13 (BUILT, T40, T42, [CTR-AS-0018](../contracts/asset-suite.md#CTR-AS-0018)); a PERCENT payment in flight across a rate change reverts `TaxMismatch(expected, got)`, refused at the simulation by name (a node pre-check from `taxConfig()` is SPECIFIED) | ERPs, issuers | ERPs use AMOUNT; issuers announce a rate change and drain PERCENT queues across its `eta`; the client re-signs a refused job |
| `UARelayFee` gained `batch` and `nonce` (new typehash, BUILT T38 `e273978e`, [CTR-MTX-0027](../contracts/metatx.md#CTR-MTX-0027)): a relay-fee job names `args.batch`, `args.nonce` on the payer's own lane; an old-typehash signature is refused; the router's CREATE2 address moved | relay-fee job producers, deployers | sign the new struct (a lane may be dedicated to relay fees); redeploy the router, the new address in the deployments JSON |
| Pay lanes are free (BUILT T37 `3740b85e`, [CTR-MTX-0031](../contracts/metatx.md#CTR-MTX-0031)): the node no longer checks `batch == payLane(entryRef)`, nonce 0 on a pay; one `entryRef` may be paid several times | ERPs, reconcilers | add the amounts of one key; keep `payLane` only as an own convention |
| An `msig` registered with a KEM key is refused `UAKemHolder` (BUILT, T66a, [CTR-UA-0032](../contracts/accounts.md#CTR-UA-0032)) | clients on the old builders | register the `msig` without a KEM key; senders seal to each accepted member's own key |
| A factory creator is a 32-byte UA id (canonical; a native id still in its 20-byte form) in a feed, job field or export (PLANNED: the node decodes no `TokenCreated` / `DexCreated` today, so no node shape moves) | feed consumers | read creators as `bytes32` ids ([CTR-TOK-0027](../contracts/token-wrappers.md#CTR-TOK-0027)) |
| The regulated kinds 8–13 and `ComplianceRegistry` (BUILT, T24–T36, [asset-suite §2](../contracts/asset-suite.md#2-regulated-controls)); `TokenConfig` gained field 6 `reg` for every kind (a plain kind sends it zero, else `ConfigFieldForOtherKind(6)`); the plain kinds refuse bits 5–10, 21, 22 with `FeatureInvalidForKind` | token creators, the wizard, deployers | encode `reg` on every kind; deploy the regulated releases and the registry with the release set (deployments JSON `compliance_registry`, `compliance_registry_codehash`) |
| The `GovernanceRouter` gained the eight control ops `mtxFreeze`, `mtxUnfreeze`, `mtxForceTransfer`, `mtxPause`, `mtxUnpause`, `mtxRecordOrder`, `mtxRevokeOrder`, `mtxOperatorTransfer` (BUILT, T32); the token has no `mtx` twin | issuers, compliance holders, node call tables | relay a holder's control as a router job (`gov_router`), fee 0; a contract holder signs by ERC-1271, an `msig` holder through the registry |
| Regulated refusals by name at the node and the venue (`Frozen`, `TokenPaused`, `NotEligible`, `FeeRecipientFrozen`, `RegistryUnavailable`, `RegistryGasStarved`), regulated legs and alerts (BUILT, T35, [regulated legs](#regulated-legs)) | node operators, venues, wallets | set the registry keys for a venue; watch the alerts; use the runbook below |
| Bit 32 `AUDITOR` on the confidential kinds (BUILT on branch `prefreeze-contracts`, [CTR-GOV-0031](../decisions/CTR-GOV-0031.md), spec `superpowers/specs/2026-11-17-set-auditor.md` §5.3; the router's `mtxSetAuditorKey` / `mtxSetAuditorUA`, a confirm before `eta` `queued` as `AUDITOR_NOT_READY`, then sent only while its proposal is confirmable, else `dead` `AUDITOR_PROPOSAL_GONE`, the hold kept in the node store's `auditor_hold`: **sign the confirm at `eta`**): a holder replaces the auditor after `max(noticePeriod(), grantDelay)` (0: at once); a transfer proven against the outgoing auditor and mined after the apply is `dead` | token admins, wallets, auditors | watch `AuditorKeyProposed` / `AuditorUAProposed`; to stop a hostile proposal **revoke the holder before `eta`**; **never `disableFeature(32)` after a hostile apply** (it freezes that auditor for good); the way back is a new holder (`grantDelay`) proposing the previous auditor with its consent (`D`); wallets re-prove transfers built before an apply |
| The node's TLS trust roots (BUILT, branch `node-deps-1128`, [NODE-GEN-0017](../decisions/NODE-GEN-0017.md)'s Change): webpki-roots 1.0.9 → 1.0.12 drops nine roots and adds none (Buypass Class 2 and Class 3 Root CA, Certigna Root CA, DigiCert Trusted Root G4, emSign ECC Root CA - C3 and - G3, emSign Root CA - C1, QuoVadis Root CA 1 G3 and 3 G3); the node's clients (`scaas_rpc::tls`: rustls, ring, webpki-roots; reqwest 0.12's `rustls-tls` before 2026-11-29) make this bundled list the node's only trust store | node operators | an RPC, gateway, verifier or peer endpoint whose certificate chain ends at one of these roots fails TLS after the upgrade: move it to a certificate under another root |
| Branch `pqz-proof-hash` (BUILT for the config field and the contracts' landing; [CTR-PQZ-0082](../contracts/pq-zero-knowledge.md#CTR-PQZ-0082), [CTR-PQZ-0083](../contracts/pq-zero-knowledge.md#CTR-PQZ-0083); UNAUDITED): **job shape change**. `ConfidentialConfig` gains `pqzProofCarry` (`uint8`, 0 `PROOF`, 1 `HASH`) after `pqzOpening`, before `pqzPool`; the `TokenConfig` encoding moves for every kind. A `mtxCreateToken` job names it under `args.config.conf`; a config without it is refused by name (`BAD_PAYLOAD: args.config.conf.pqzProofCarry: missing`), never read as 0. It is 0 on every kind but 4, 5, 12 and 13 (`ConfigFieldForOtherKind(4)` otherwise). Every proof landing writes its proof's hash to state (97,920 state gas more): the views `pqzDebitRecord`, `poolDeposit`, `poolNullifier`, `poolStepA` gain a last word `proofHash`, and so do the records inside the pages `poolDeposits` and `poolSpends`, which a reader of the old shape misreads | token creators, the wizard, `mtxCreateToken` job producers | send `"pqzProofCarry": 0`; update `clientkeys` / `ua-rs` and the node together; decode the two pages with the new word |
| <a id="second-auditor-job-shape"></a>Branch `second-auditor-node` (BUILT; [second auditor](job-api.md#second-auditor-jobs), [`HASH` tokens](job-api.md#pqz-proof-carry); UNAUDITED): **job shape change** for PQZ tokens whose `pqzProofCarry()` is 1. Every proof-carrying job on such a token names `args.proof_hash` and may leave `args.proof` out; the old shape, accepted before and refused by the token, is refused `PROOF_FIELD_MISMATCH`, `dead`, and `proof_hash` on any other token is too. A debit without its proof brings its own `pqz_verdict`: nobody is asked for one. New, no old shape moves: ten rows for payments with a second auditor, `contract` always named | PQZ job producers, relayer operators | read the token's `pqzProofCarry()` once (it never changes) and send the shape it asks for; the node's store migrates to schema version 6 at its first start and there is no way back, an older binary refuses it: copy the store file before the upgrade, going back needs that copy. Not shown on a chain: a taxed payment or a pool payout with C ([what the e2e shows](job-api.md#second-auditor-e2e)) |

**Regulated kinds: emergency runbook** (regulated-kinds spec §3.6, F-06, M-06; [CTR-GOV-0009](../decisions/CTR-GOV-0009.md),
[CTR-AS-0021](../contracts/asset-suite.md#CTR-AS-0021)): who stops what at once, who only after `grantDelay` (≤ 30 d).

| Threat | At once | After `grantDelay` |
|---|---|---|
| Compromised issuer (bits 5–7) | its harm is bounded: ≤ 30 d per issuer-only freeze (≤ 60 d per episode), ≤ 7 d pause, then cooldowns; `unfreeze` and `unpause` by another issuer root | owner `revokeRole(5/6/7)` or `disableFeature`, confirmed by the proposer |
| Compromised `FORCE` holder | compliance `revokeOrder` of each live record; or owner `revokeRole(10, ·)` of every compliance root; or `disableFeature(RECORD)`; each stops `FORCE` | owner `revokeRole(6)` |
| Compromised compliance (bit 10) | owner `revokeRole(10, holder)` (not delayed); `FORCE` still needs a frozen subject and the issuer | — |
| Registry hostile, unavailable or gas-starving | admin `disableFeature(28)` (`KYC`, group 3s) when not locked: two calls with `grantDelay`; `enableFeature(28)` again, at once, once the registry is trusted; a locked bit has no recovery, as disclosed | — |
| Compromised list holder (bits 8, 9, group 3s, [CTR-AS-0031](../contracts/asset-suite.md#CTR-AS-0031)) | it denies or unlists any account at once; the bits are never switched off, so relief is a holder's list edit | admin `revokeRole(8 / 9)`, at once (not delayed); a second holder granted ahead avoids the `grantDelay` of a new grant |
| Before `enableFeature(8)` (an allow list) | list, `ALLOWED`, every party first: the holders, the DEX and its `puller()`, `RelayFeeRouter`, the tax recipient and every fee recipient, wrappers holding the token, the clones and escrows; check the issuer seat (or a granted lister) holds bit 8 (`ListHolderMissing` otherwise). A contract holding a denied or unlisted party's units cannot pay it out until a holder edits the list; a payout to several recipients reverts as a whole when one is blocked | — |
| Owner proposes a relaxation | `RelaxProposed` is public for `grantDelay`; the node alerts | the proposer confirms in the window |
| Branch `ua-mtx-fix2-contracts` (BUILT, Fable review D P3-2): the router ops `mtxDeprecateToken`, `mtxDeprecateDex`, `mtxDeprecateRelease`, `mtxSetTokenKindEnabled`, `mtxSetClassKindEnabled` take a named field `chainUid` (the chain's `chain_uid`, signed in the struct; [token-wrappers.md](../contracts/token-wrappers.md#factory)) | router job producers, clients | send `chainUid`; a job without it is refused by name (`BAD_PAYLOAD` on the missing field), never silently `dead` |
| Branch `ua-mtx-fix2-contracts` (BUILT, merge of `ua-mtx-fix2-dex`, [CTR-DEX-0032](../decisions/CTR-DEX-0032.md)): a `mtxCreateDex` job's `args.config` (`ISCaaSDex.DexConfig`) has two more named fields, `features` and `lockedFeatures` (bit 29 `CLOSED_MARKETS`; `"0"` for the default open DEX) | creation job producers, clients | send both fields; a config without them is refused by name (`BAD_PAYLOAD: args.config.features: missing`), never silently `dead` |
| Branch `ua-mtx-fix2-contracts` (BUILT, owner 2026-11-12, [CTR-DEX-0032](../decisions/CTR-DEX-0032.md)): the DEX venue serves every client market of an open DEX (bit 29 `CLOSED_MARKETS` clear, the default), listed or not, and on a closed DEX only the listed pairs; each token's order form is the factory's answer (`versionOf`), no longer the DEX's `tokenKind`; a `FeatureDisabled(29)` of the DEX opens the waiting markets without a restart, with the client's resting orders on them ([NODE-DEX-0020](dex-venue.md#NODE-DEX-0020)); a market whose check is unread at start is read again each round, not served meanwhile; an unreadable `features()` stops the venue at start (fail closed) | DEX venue operators, market configuration in the client | configure the markets you want served; on a closed DEX `setMarket` them first; an unlisted market of a closed DEX is logged "not served until it opens" |
| Branch `ua-mtx-fix2-contracts` (BUILT, owner 2026-11-12, [CTR-GOV-0027](../decisions/CTR-GOV-0027.md)'s Change): the router ops `mtxTransferAdmin`, `mtxPublishTokenEnv`, `mtxPublishDexEnv`, `mtxPublishClassEnv` take a named field `chainUid` (the target's `chainUid()`: a token's, the DEX's, the factory's, a `ComplianceRegistry`'s), and `mtxSetChainEntries` takes `entries` (a named `ChainEntries` object) and `chainUid`; the direct `transferAdmin(newAdmin, chainUid_)`, the three env publishes, `revokeApproval(key, chainUid_)` and `setChainEntries(entries, chainUid_)` take the word too; a `ComplianceRegistry` is deployed with `(admin, govRouter, chainUid)` | router job producers, clients, deploy scripts | send `chainUid` (and `entries` as one object); a job without it is refused by name (`BAD_PAYLOAD` on the missing field), never silently `dead`; a direct call with another chain's word reverts `ChainUidMismatch` |
| Branch `ua-mtx-fix2-contracts` (BUILT, Fable recheck-2 P3-1, [CTR-GOV-0027](../decisions/CTR-GOV-0027.md)): the router op `mtxRenounceAdmin` takes a named field `chainUid` (the target's `chainUid()`: a token's, the DEX's, the factory's), signed in `UARenounceAdmin`; the direct `renounceAdmin(chainUid_)` and the three release deploys (`…, chainUid_`) take it too | router job producers, clients, deploy scripts | send `chainUid`; a job without it is refused by name (`BAD_PAYLOAD` on the missing field), never silently `dead`; a direct call with another chain's word reverts `ChainUidMismatch` |
| Branch `ua-mtx-fix2-contracts` (BUILT, B P3-2, owner 2026-11-12): a `SmartKeyAccount` or `MandateWallet` signer (`from` = the wallet on a token, the DEX, the router, the registry) answers ERC-1271 by ERC-7739 only ([accounts.md CTR-ACC-0002](../contracts/accounts.md#erc1271-wrap)); a raw-digest signature fails `MetaTxBadSignature` in simulation and the job goes `dead` | clients signing for a contract wallet | sign `erc7739TypedData(td, wallet)` and send `erc7739Signature(inner, td)` (clientkeys); the account's own entries are unchanged |
| Branch `ua-mtx-fix2-contracts` (BUILT, owner 2026-11-12, [CTR-GOV-0025](../decisions/CTR-GOV-0025.md)): a token created with bit 17 and `rescueTo` 0, and every DEX and puller created with `rescueTo` 0, rescue to the constant dev address `0xEA6267e8E26fee29babCD5dA1AEEdaA02168D099` (owner 2026-12-03: the vault rebuilt with a new first admin; was `0xf687dc5A3CdA3ac47032AD9DD07730aAeCEa0e73`, owner 2026-11-29: the vault rebuilt with OpenZeppelin 5.7.0; before it `0xd33d17991f57BefB4CcBb3E57c477c10BdE5B465`) (a `RescueVault`: first rescuer, who receives, the dev EOA `0x0389f77E846ff687d44db57bcC9DCB55dd6f4131`; first admin, who only sets the rescuer, the native UA `0xc2c7d325ab26063a7e6b0385a829b97f92902788`, before 2026-12-03 `0xAb92b0E9bD2E18F7003c30dAFE93Ef9bc3e1248C`; branch `ua-mtx-rescue-vault`); `rescueTo()` returns it; `RescueOff` is gone | token and DEX creators, indexers | pass a `rescueTo` to keep your own destination; an indexer reading `rescueTo()` sees the constant, never 0, on those contracts |
| Branch `ua-mtx-fix2-contracts` (BUILT, owner 2026-11-12, [CTR-MTX-0086](../contracts/metatx.md#CTR-MTX-0086)): the payee-fee rename. The token entry `mtxPayReceiverFee` is `mtxPayWithPayeeFee` (op `UAPayeeFee`, a new typehash: the payee signs the new struct name), the view `receiverFeeDigest` is `payeeFeeDigest`, the event `UAReceiverFeePaid` is `UAPayeeFeePaid`, the errors `ReceiverFee*` are `PayeeFee*`, the UA purpose `receiver-fee` is `payee-fee` (a new purpose tag: a derived payee signs under it), the job field `receiver_fee` is `payee_fee` | job producers, clients signing the payee's co-signature, indexers | send the op `UAPayeeFee` and the field `payee_fee`; a job with `receiver_fee` is refused by name (`RECEIVER_FEE_REFUSED`), never silently `dead`; a job carrying `payee_fee` is refused `PAYEE_FEE_REFUSED` on every family (the payee fee goes only as the EVM op; the other families have no such entry); an op naming `mtxPayReceiverFee` or `UAReceiverFee` is refused `UNKNOWN_ENTRY`; a co-signature over `UAReceiverFee` or under `receiver-fee` fails `MetaTxBadSignature`; index `UAPayeeFeePaid` (topic `0x99d49c28…`), no longer `UAReceiverFeePaid` |
| Branch `ua-mtx-fix3-chainuid` (BUILT, owner 2026-11-13, [CTR-GOV-0028](../decisions/CTR-GOV-0028.md)): the router ops `mtxGrantRole`, `mtxRevokeRole`, `mtxSetGrant`, `mtxCancelGrant`, `mtxDisableFeature`, `mtxEnableFeature`, `mtxPqzSetVerifier`, `mtxPqzCancelVerifier`, `mtxPqzRevokeVerifier`, `mtxSetVerifierFee`, `mtxSetKycProvider`, `mtxSetCompliance` and (owner 2026-11-13, second ruling) `mtxRenounceRole` take a named field `chainUid` (the target's `chainUid()`: a token's, the DEX's, a `ComplianceRegistry`'s), the last op field, signed in the struct (thirteen new typehashes); the direct `grantRole`, `renounceRole`, `setGrant`, `cancelGrant`, `revokeRole`, `disableFeature`, `enableFeature`, `pqzSetVerifier`, `pqzCancelVerifier`, `pqzRevokeVerifier`, `setVerifierFee`, `setKycProvider` and `setCompliance` take a trailing `chainUid_` | router job producers, clients, deploy scripts, admins and role holders calling directly | send `chainUid`; a job without it is refused by name (`BAD_PAYLOAD` on the missing field), never silently `dead`; a direct call with another chain's word reverts `ChainUidMismatch`; a signature over the old struct fails `MetaTxBadSignature` |
| Branch `burner-wrap-caps` (BUILT, build 3zb + 3zc; owner 2026-11-13, [CTR-GOV-0028](../decisions/CTR-GOV-0028.md)'s Change): 25 more router ops take a named field `chainUid` (the target's `chainUid()`), the last op field, signed in the struct: the 24 holder ops (`mtxMint`, `mtxMintToUA`, `mtxDisableWrap`, the three rate ops, `mtxSetWrapMember`, the eight regulated controls, the two list writes, the two tax setters, `mtxSetProofStore`, the DEX's four) and `mtxSetWrapLimits` ([job-api.md](job-api.md#holder-chain-word)); every direct entry of a role holder (and the admin's `setWrapLimits`) takes a trailing `chainUid_` | router job producers, clients, role-holder contracts (an issuer's minter contract, a rate-admin timelock, a guardian, a Safe), deploy scripts | send `chainUid`; a job without it is `BAD_PAYLOAD: args.chainUid: missing`, never silently `dead`; old calldata on a router is `CALL_TARGET_REFUSED`; rebuild a role-holder contract against the new ABI and have it read `chainUid()` ([integration.md](../integration.md#holder-chain-word)); a holder's direct call with another chain's word reverts `ChainUidMismatch` |
| Branch `burner-wrap-caps` (BUILT, build 3zb + 3zc; [CTR-GOV-0029](../decisions/CTR-GOV-0029.md), [CTR-GOV-0030](../decisions/CTR-GOV-0030.md)): a `mtxCreateToken` job's `args.config` has two more named fields, `roles.burner` (`bytes32`) and `maxWrapSupply` (`uint256`, after `maxSupply`); the `TokenConfig` encoding moved for every kind | token creators, the wizard, `create` job producers | send both (0 = none); a job of the old shape is refused by name (`BAD_PAYLOAD: args.config.roles.burner: missing`, `…maxWrapSupply: missing`), never filled with a default |
| Branch `burner-wrap-caps` (BUILT, build 3zb + 3zc; [CTR-GOV-0030](../decisions/CTR-GOV-0030.md)): new router ops `mtxSetMaxSupply`, `mtxSetMaxWrapSupply` (fee mode `NONE`); with a non-zero `grantDelay` the first landed op is a **proposal** (`MaxSupplyProposed` / `MaxWrapSupplyProposed`, `eta`), the same op again in `[eta, eta + grantDelay]` applies (`…Set`); a send past the window proposes again | admins of wrapped tokens, operators reading `landed` | read the event, not `landed`; supply-cap verdicts ([submit-lanes.md](submit-lanes.md#supply-cap-verdicts)): a wrap or a mint above a cap and a setter before its `eta` or under a floor wait `queued` (`SUPPLY_CAP_REFUSED`) until they land, expire or reach the attempt cap |
| Branch `burner-wrap-caps` (BUILT, build 3zb + 3zc; [CTR-GOV-0029](../decisions/CTR-GOV-0029.md)): on a `BURNER` token `mtxBurn` is role-checked; a burner's spent window waits `queued` (`GRANT_WINDOW_REFUSED`, also a minter's `mtxMint` / `mtxMintToUA`), every other grant refusal of the job's own subject is `dead` by name | burn job producers, issuers | grant the burner, or widen its window; this is a node rule change: before the round a mint whose window was spent went `dead` |
| Branch `ua-rs-sign` (BUILT on the lane `2064e707d`, [NODE-JOB-0029](job-api.md#NODE-JOB-0029); UNAUDITED): a `register` job of an ML-DSA key (0x0130 / 0x0131 / 0x0134) on a registry without the ML-DSA precompile makes the lane send the key's `cacheExpandedKey` parts first (1 / 2 / 3 transactions of 40–48 M gas each, paid by the lane, explicit limit estimate × 1.05 within the block); the `register` waits `queued` under `UA_KEY_NOT_CACHED` until every part landed, `dead` only for the part's own revert or the chain's limit. T21 (owner 2026-11-16): a `register` whose `pop` the node's off-chain check refuses is `dead` as `UA_REGISTER_POP_REFUSED` and gets no part; the parts stop at `breaker.call_budget_pct` of `gas_budget_per_hour` (default 50, the `call` share; the parts in flight count at gas limit × max fee until their receipt, a named `cacheExpandedKey` job is admitted the same way, T21 L81); the lane sends parts only with `max_gas_per_tx` ≥ the part's estimate × 1.05, otherwise (or over the RPC's gas cap) the `register` waits `UA_KEY_NOT_CACHED: part <n> over this lane's cap` for another sender; each part has a `~node` job row in the store, tracked after a restart, live beside a gap-fill until a receipt settles it (T21 L80); the new plain row `cacheExpandedKey {kind, pk, part}` (PERMISSIONLESS) takes a consumer's own part jobs, wrong `kind` / `pk` length / `part` refused `BAD_PAYLOAD` by name | node operators, registration producers | budget the lane's gas for the parts (spend breaker and its `call_budget_pct`, NET-EVM-0011); set `max_gas_per_tx` ≥ 50 M on a lane that should send parts; read `UA_KEY_NOT_CACHED` as waiting, not failed; no job shape is removed |
| Branch `multi-gen-verify` (BUILT, plan 2026-11-19-registry-verify-only-kinds Task 16, [CTR-UA-0065](../contracts/accounts.md#CTR-UA-0065); UNAUDITED): **config shape change**. `ua_registries = ["0x…", …]` (every generation of the `UARegistry` line, any order) replaces `ua_registry`, which is refused by name at load; `ua_registries` on a non-EVM family is refused. At start the node reads each entry's `chainUid()`, `generation()`, `predecessor()`, `kindEnabled(0x0142)`, `txGasCap()` and does not start on `UA_LINE_CHAIN_UID` (another chain), `UA_LINE_ROOT` (not exactly one generation 1 with predecessor 0), `UA_LINE_GAP` (a predecessor no entry, generations not consecutive), `UA_LINE_FORK` (two entries on one predecessor, an entry twice), `UA_LINE_DEPTH` (more than 16). A registry job sent to the wrong generation is `dead` before sending: `UA_VERIFY_ONLY` (a registration or `cacheExpandedKey` off `kindHome(kind)`), `UA_WRONG_GENERATION` (`setKemKey` / `acceptMembership` / `updateMsig` off `holderOf(ua)`, a PQZ write off `pqzHomeOf(ua)`); each names its target. NODE-JOB-0029: `UA_KEY_NOT_CACHED` names the holding generation (`holderOf(ua)`) where the parts belong, the job stays `queued`; a part the holder refuses (`UAKeyCache`) is `dead` `UA_KEY_NOT_CACHEABLE`. A derived subject's job is sent with its simulated limit up to the line's `txGasCap()`; a `UAVerifyGas` simulation, or a receipt that reverted `UAVerifyGas` at the gas it was sent with, waits `queued` `UA_VERIFY_GAS`, never `dead`. The indexer reads every generation (`UARegistered`, not ingested) and the PQZ key-version events of every generation that enables `0x0142`; a `pqz-mlwe` key hash proven for two UAs of the line marks the second `UAPqzPopStored` row `alert` with `pqz_key_owned_twice` (in memory: a hash proven before a restart is not seen) | node operators, registry job producers | list every generation in `ua_registries` (the deploy book's line); send a registration to `kindHome(kind)`, a key write to `holderOf(ua)`, a PQZ write to `pqzHomeOf(ua)`; watch `pqz_key_owned_twice` alerts |
| Branch `pool-shared` (BUILT, Part S Task 3 of the PQZ pool L2 plan, PQP-0001 and ZAP-0001; UNAUDITED): **job shape change**. `ConfidentialConfig` gains `pqzPool` then `zetherPool` after `pqzOpening`; the `TokenConfig` encoding moves for every kind. A `mtxCreateToken` job names both under `args.config.conf`, every field by name: `pqzPool {mode, hashMatrix, hashKind, ragequitMode, associationMode, aspUA, auditorLink, denominations, maxFee}`, `zetherPool {mode, denominations, ragequitMode, auditorLink, associationMode, aspUA, depositProofSystem}` (`denominations` a list of decimal `uint64`). A config without either object or its `mode` is refused by name (`BAD_PAYLOAD: args.config.conf.pqzPool: missing`, `….mode: missing`), never read as 0. On this release no pool is built: a kind with no pool design (0, 1, 8, 9) and the other design's field take every field zero (`ConfigFieldForOtherKind(4)` otherwise); a kind's own field `DEFAULT` (0) or `OFF` (2) with every other field zero is accepted and off, `CUSTOM` (1) is `ConfigFieldForOtherKind(4)`, a mode above 2 or another field set `PoolConfigInvalid(<position>)` | token creators, the wizard, `mtxCreateToken` job producers | send both objects with every field 0 / false / `[]`; update `clientkeys` / `ua-rs` and the node together |
| Branch `public-wraps-build` (BUILT, public wraps plan Task A7, [PWR-0014](../superpowers/specs/2026-12-04-public-wraps.md#PWR-0014); UNAUDITED): a plain row `OpenFactory.createPublicWraps {underlying, wrapKind}` of the new contract kind `open_factory` (needs `token_factory`), the parameter `params.relay_unsigned_public_wraps` (default `false`: `UNSIGNED_WRITE_NOT_PAID`), the refusal `PUBLIC_WRAP_ADDRESS_MISMATCH` (the job stays `queued`) and the waiting reason `PUBLIC_WRAPS_PENDING` ([public wraps](job-api.md#public-wraps-calls)); no job shape of an existing entry changes | operators of a chain with an `OpenFactory`; job producers | **The flag** opens the direct row only: with it on, the lane pays up to one transaction at its cap per send, up to three sends per job, for any underlying a client of a granted namespace names; a hostile underlying can burn the whole limit at inclusion (the bounds are the namespace's grant and the gas breaker; the grief score has no subject here). **Cap sizing:** `max_gas_per_tx` a little over one `publicWrapGas()` of the kind's latest release; the default 3,000,000 is under every creation (kind 3's reserve is 7,877,000), so the job is refused with the simulated `PublicWrapGasLow`; a cap between one and three creations makes more sends per job. **Relay fee:** the flag does not close the relay path: an operator that serves relay fees serves `createPublicWraps` as a relay fee's inner call (the inner target held to the configured `token_factory`), at the lane's gas, which can end at its limit with no fee. A consumer sees a direct job end `consumed`, never `mined`; a cancel while one of its sends is unsettled answers `409 TOO_LATE` (store-backed jobs); the job can stay `queued` under `PUBLIC_WRAPS_PENDING` past its `validUntil` until its sends settle. **A producer on the legacy pull path** keeps the job's row itself: a report `queued` under `PUBLIC_WRAPS_PENDING` is no failed attempt (a three-send job gets six or more), and ending the row while the reason names a send in flight does not stop that send, which may land ([public wraps](job-api.md#public-wraps-calls)) |
| <a id="shared-pool-entries"></a>Branch `pqz-pool-l2` (BUILT; review C-5; UNAUDITED): **job shape change** for Zether pool producers. Six entry names now exist on both `zether` and `pqz`: `mtxPoolDepositHidden`, `mtxPoolDepositPublic`, `mtxPoolWithdraw`, `mtxPoolWithdrawHidden`, `mtxPoolRagequit`, `mtxPoolPayWithTax`. The taxed payment `mtxConfidentialPayWithTax` is a seventh. A job naming one without `contract` (and without a `struct` only one family has), accepted before as the Zether row, is refused `ENTRY_AMBIGUOUS`, on the pull path `dead` | Zether and PQZ pool job producers | always name `contract: "zether"` or `contract: "pqz"` (test `a_shared_pool_entry_names_its_contract`) |
| Branch `pqz-tax-contract` (BUILT; [CTR-GOV-0037](../decisions/CTR-GOV-0037.md), ABS-0010; UNAUDITED): **job shape change** for PQZ payments. `mtxConfidentialTransferSingle`, `mtxConfidentialTransferSingleCompact`, `mtxConfidentialTransfer`, `mtxConfidentialTransferCompact` and `mtxConfidentialPayWithTax` of `pqz` take three more fields in `args`, before `proof`: `auditorUA` (`bytes32`), `auditorKeyVersion` (`uint64`) and `auditorCheck` (`uint8`, 0 to 2). A job of the old shape is refused `BAD_PAYLOAD` naming the missing field (`args.<field>: missing`), on the pull path `dead`; a flag above 2 is `BAD_PAYLOAD` too; a signature over the old typed struct or the old `PqzAuth` does not verify. On the lane `AuditorNotListed` and `AuditorNotAssigned` wait `queued` under `AUDITOR_REFUSED`, `AuditorKeyMoved` is `dead` only when the signed version is below the current one ([the table](submit-lanes.md#NODE-LANE-0009)) | PQZ job producers and signers | name the three fields, all 0 when the payment carries no auditor copy, and sign the new `PqzAuth` and typed struct |
| Branch `zether-tax-pool` (BUILT; [CTR-GOV-0037](../decisions/CTR-GOV-0037.md), ABS-0001; UNAUDITED): **job shape change** for Zether payments. `mtxConfidentialTransferSingle`, `mtxConfidentialTransfer`, `mtxConfidentialTransferCompact` and `mtxConfidentialPayWithTax` of `zether` take two more fields in `args`, before `proof`: `auditorUA` (`bytes32`) and `auditorCheck` (`uint8`, 0 to 2). A job of the old shape is refused `BAD_PAYLOAD` naming the missing field (`args.<field>: missing`), on the pull path `dead`; a flag above 2 is `BAD_PAYLOAD` too; a signature over the old typed struct does not verify. On the lane `AuditorNotListed` and `AuditorNotAssigned` wait `queued` under `AUDITOR_REFUSED` | Zether job producers and signers | name both fields, 0 and 0 when the payment carries no auditor copy, and sign the new typed struct |
| Branch `node-pool-round` (BUILT; PTX-0040, PTX-0041; UNAUDITED): **a new job**, the PQZ taxed payment `mtxConfidentialPayWithTax` of `pqz` ([the row](job-api.md#call-table)), every field named (a record or a list as one hex string is `HEX_ARGS_REFUSED`). Its verdict is asked under the token's tax id. An error of its terms (`ConfTaxClassUnknown`, `ConfTaxClassRetired`, `TaxAccountMismatch`, `TaxTermsMismatch`, `FeeFloorMismatch`; PTX-0009, PTX-0035) is `dead` by name. A new fee setting `hidden_fee_ua` (EVM and Hedera) names the operator's UA its hidden fee is paid to: a job whose fee leg pays another UA is `RELAY_FEE_REFUSED`, `dead` ([its price](job-api.md#taxed-payment-price)) | operators; producers of taxed payments | set `hidden_fee_ua` in the fee file before relaying taxed payments for a fee; a wallet names this node's UA as `feePayee`, and signs again after the token's class or tax account changed |
| Branch `node-pool-round` (BUILT; [CTR-GOV-0038](../decisions/CTR-GOV-0038.md); UNAUDITED): **a new job kind**, the router's `mtxSetRoleHolderLevel` (`UASetRoleHolderLevel`: `from`, `target`, `level`, `chainUid`), at fee 0. Its `RoleHolderLevelInvalid` (a level out of range) is `dead` by name, as is a grant's `RoleNotContract` (a holder the token's level excludes: the setter never raises it) | admins of a token | upgrade the node before sending the op |
| <a id="expiry-end"></a>Branch `node-pool-round` (BUILT for the EVM and Hedera lanes; [NODE-LANE-0009](submit-lanes.md#expiry-deadline), [NET-HED-0008](../networks/hedera.md#NET-HED-0008); UNAUDITED): **how a job ends by time changes.** At its own `validUntil` a job is sent no more, and once the node's own transactions for it are settled it ends: `consumed` when its nonce is spent; else `dead`, `expired before submit` when the latest block is past the deadline its bytes sign, `SEND_WINDOW_CLOSED` when it is not or they sign none (the reason names that deadline, or says there is none). No job waits for a later signed deadline. `queued` under `EXPIRY_UNREAD`: the read failed (an endpoint that refuses a state read by block hash), tried again every 60 s. `consumed` with an error that starts `unknown:` (with the colon): the lane's nonce was used and no receipt of a sent hash was found (the hashes are in the error); the plain `unknown` is, as before, a job whose own nonce is spent by a transaction this node does not know. Hedera: past the deadline a transaction that never reached consensus gives its slot to a 0-value transfer of the lane's key to itself; `broadcast` under `GAP_FILL_WAITS` says why that transfer cannot be sent | operators; job producers and clients | read `SEND_WINDOW_CLOSED` as "not sent by this node any more", never as "cannot land": to go on, queue the **same** bytes with a later `validUntil` or sign again on the **same** nonce, never a new one while the old bytes are valid; to give up, cancel the nonce. On `unknown:`, look the hashes up before signing again. Under `EXPIRY_UNREAD`, use an endpoint that serves state by block hash; a Hedera JSON-RPC relay must be 0.80 or newer. Under `GAP_FILL_WAITS`, fund the lane or change the relay |
| Branch `node-hidden-fee` (BUILT; [ZTX-0031](../superpowers/specs/2026-12-22-zether-taxed-payment.md#ZTX-0031), PTX-0040; UNAUDITED): **the Zether taxed payment is priced as the PQZ one.** A `mtxConfidentialPayWithTax` of `zether` with a fee leg, relayed before at any fee, now takes the fee rule of its function, its token or `default`: under a converting rule what it pays this node in public (the envelope's fixed fee, and with `hidden_fee_ua` the hidden fee's public floor and the token's `confidentialFee()`) must reach the quote, else `RELAY_FEE_REFUSED`, `queued`; a fee leg to another UA than the rule's `hidden_fee_ua` is `RELAY_FEE_REFUSED`, `dead` ([the price](job-api.md#taxed-payment-price)). The taxed entries of both families are refused by name on a token of a kind that has none (`CONTRACT_KIND_MISMATCH`, before the simulation), and a record of theirs given as hex is `HEX_ARGS_REFUSED` instead of `BAD_PAYLOAD`. No job changes shape | operators; producers of taxed payments | to earn the hidden fee, register a Zether account whose secret stays in your wallet and set its UA as `hidden_fee_ua` in the token's table or in the function's entry (a Zether and a PQZ account are two UAs: a UA hashes its key together with its family's tag, so **a PQZ UA left in `default` now refuses every Zether fee leg on a token without its own table**, and a Zether UA there every PQZ one; name it in the token's table, or in `default` under each family's `functions."mtxConfidentialPayWithTax(…)"` entry); size `max_gas_per_tx` for the forms you relay. The floor follows the token's `minAmt`, which the holder of bit 23 can lower at once |
| Branch `node-evm-door` (BUILT, [NODE-GW-0011](gateway.md#NODE-GW-0011); UNAUDITED): an item accepted at `POST /v1/op` or `POST /v1/ua-metatx` is a row of the node's store before its answer, and a restart loses none. `202` gains `intent_id`, which `GET /v1/intents/{intent_id}` answers. A repeat of the same item is `200` with the row's state, a `dead` or `reverted` row included, until the row is purged. The `503` texts `submit busy` and `submit stopped` are gone: a store that does not write answers `503` with code `SUBMIT_BUSY`. `429 QUOTA` is counted **per chain**, on `/v1/ops` too: one chain's live `~gateway` rows are at most the namespace's `max_live_jobs`, the store's at most that times the configured chains. An item bound to a relayer that is no lane of the chain is `RELAYER_NOT_OURS`; `503 LANES_UNKNOWN` is the node's own fault, not the item's. A row past its deadline ends `dead` or `consumed` without a lease's turn, the breaker open or not. `attempt_count` grows when a transaction is journaled, no longer at the lease | node operators; wallets that post to a gateway | size the store for the cap times the chains; a wallet whose row ended `dead` or `reverted` signs again with a new nonce or deadline, a repeat of the old bytes is never queued again; read `attempt_count` as transactions journaled |
| <a id="relay-poll-sent"></a>Branch `node-generic-lane` (BUILT; UNAUDITED), **job shape of the pull path, every lane:** a pull source says which of its queued jobs had a transaction recorded before. It sets `relay_poll_sent: true` in its `node_config` answer and `sent: true` on each such `relay_poll` row ([job-api.md](job-api.md#legacy-pull)). **A source that does neither loses the `dead` of a payload the node cannot read or refuses to take** (another release's job shape, a refused hex form, an entry not on the allow-list) and of a job that the node's policy or the chain's simulation refuses, on every lane (the EVM lane too since branch `node-sui-epoch`; past the job's deadline, read on the chain, it is still `dead`): the node cannot know whether an earlier build sent the job, so it reports `consumed` with `unknown: not known whether a transaction was sent; its payload cannot be read here; <reason>`. With the declaration, a row without `sent` is `dead` with its reason as before; one with `sent: true` that is refused before its deadline is never `dead` either: `consumed`, `unknown: <reason>; sent before`. **A source that hands out fills of orders MUST declare it** (Soroban's `settle` of two UA makers, Hedera's `mtxSettle`, `mtxExchange*` and `mtxHybrid*`: the orders sign no nonce, so a second transaction of the same fill can run too). A job this process sent is never built again while it cannot tell whether that transaction ran; after a restart only the source's row says that it was sent, and without the declaration such a fill is built a second time | operators; authors of a pull source | set `relay_poll_sent` only when `sent` is written for every job that was ever `signed` or `broadcast` and is `queued` again; the node reads it at its start and with every later `node_config`. Without it, look up a `consumed` job with `unknown:` in the event feed at finality before signing again |
| <a id="send-pending"></a>Branch `node-generic-lane` (BUILT; UNAUDITED), **every lane but the EVM's: a claimed job is asked for by its earlier hashes before it is built again.** One that landed ends the job under its own hash (`signed` again with that hash, then `mined` or `reverted`); one that waits in the network holds it `queued` under `SEND_PENDING`, looked at again after 10 s, no attempt counted; a status not read holds it under `EXPIRY_UNREAD`. When none is seen, a job whose nonce is unused is built again, and a job with no record to read (an order's fill, a plain call) ends `consumed` with `unknown: no record tells how it ended; sent <hashes>`. Where an earlier transaction of the job is not seen and the nonce reads unused, one that reverted and was billed is retried once; the second such revert ends the job `reverted` ([NODE-LANE-0014](submit-lanes.md#NODE-LANE-0014); a restart forgets the first). A Hedera relay's `Request timeout`, `Internal error` and `Consensus node error` are its names for an unknown outcome: the same bytes go out again, and the job is not put back as refused. **NEAR:** a job stays `broadcast` under `SEND_NOT_TAKEN: <cause>` while the network does not take its transaction for a cause that may pass (`NotEnoughBalance`, `LackBalanceForState`, `ShardCongested`, any cause the node does not know): the same bytes go out again until the deadline and the lane waits with them, where the job went back to the queue before. **Hedera:** a relay that answers -32003 in place of a receipt (a transaction consensus rejected) no longer holds the job and its lane: the slot, the deadline and the lane's own transfer end it. **Soroban and Cosmos:** a transaction past the node's own time bound is given up only on a state of the chain past the bound its bytes sign | operators; authors of a pull source | accept `signed` with an earlier hash of the job; under `SEND_NOT_TAKEN: NotEnoughBalance` or `LackBalanceForState` fund the lane's NEAR account; look up a `consumed` job with `unknown:` in the event feed at finality before signing again |
| <a id="expiry-families"></a>Branch `node-generic-lane` (BUILT for NEAR, Cosmos, Aptos, Solana, Algorand, Soroban and Sui; [NODE-LANE-0009](submit-lanes.md#expiry-family-read); UNAUDITED): **a job of the other families no longer ends by the node's clock.** Past its deadline it ends by one read of the finalised chain that names its own block: `consumed` when its nonce is spent, `dead` `expired before submit` when it is not and that block is past the deadline, `consumed` with an error that starts `unknown:` when the chain may have removed the record (Aptos and Solana 30 days after the deadline, a Soroban nonce entry after its ledger) or, on Sui, always when the nonce is not seen spent: a Sui job past its deadline, or whose dry run fails, is never `dead`. A read that names no block, or fails, holds the job `queued` under `EXPIRY_UNREAD`, tried again every 60 s; **a GRAM `pay` that was sent is held so past its deadline until GRAM's read is built** (one never sent ends `consumed` with `unknown:`; so does a sent `relay_fee` or mandate, which has no record to read, at its next claim). An endpoint that answers, but with no reading of the job's nonce (a contract that refuses the query, an address that is no token), holds nothing: the job ends `consumed` with `unknown: <what was asked and what came back>`, a job never sent too (`…; not sent by this node`), for `dead` says that the nonce is unused; **the EVM and Hedera lanes answer the same**, before the deadline and past it, where a job never sent was `dead` with its refusal. A contract or an account that does not exist yet reads as a nonce not used, on the EVM and Hedera as no reading. `queued` under `EXPIRY_NOT_PAST`: a contract refused the bytes of a job that was sent before as expired, at a state later than the finalised one; tried again after 10 to 60 s, no attempt counted, and a wrapped call that expired is shown under its own reason while it waits. A job never sent does not wait: with its nonce not used it is `dead` at once, `expired before submit: <reason>`. Sui: a lane keeps every unresolved transaction, at most 16; at 16 it signs nothing more, its jobs `queued` under `LANE_JOURNAL_FULL`, no attempt counted. **A job sent before whose payload this release cannot read** (a job shape of another release, met after an upgrade; every lane, the EVM lane too) is not `dead`: it ends `consumed` with an error that starts `unknown: its payload cannot be read here`. On Hedera its transaction first has ten minutes of the chain's own time to be seen before the lane's own transfer takes the slot, and the lane waits that long. On the other families the lane goes on beside it, and the job stays `broadcast` until its slot is used or its transaction was unseen, counted anew at each restart, for as long as one can be valid: NEAR the chain's own `transaction_validity_period` in blocks, Aptos `tx_ttl_s`, Algorand 1,000 rounds, Soroban one hour, GRAM up to 30 days, Cosmos and Solana ten minutes, Sui the end of the next epoch. Sui: a transaction is signed for the current epoch and the next, and its gas coin is kept until it landed, the coin moved or that epoch ended; one signed by an earlier release never expires and keeps its coin until the coin moved. `scaas_lane_reserved_coin` names each coin kept, and a lane with no other coin puts its jobs back under `LANE_JOURNAL_FULL`, no attempt counted. **A job whose transaction the network took and then dropped, its slot used by another one,** goes back to the queue after a minute, not at its deadline. **A job sent before whose build is refused while its nonce reads unused** is not `dead` while its transaction may still land: it is held `queued` under `EXPIRY_NOT_PAST` or `EXPIRY_UNREAD`, no attempt counted, and ends `dead` only when the finalised chain is past its deadline with the nonce not used; where the job has no nonce to read it ends `consumed` with `unknown:` and the hashes this process sent (a restart forgets them: `sent before`). On the pull path only a job that was sent, or may have been, waits for its deadline this way, and it leaves the lane free: a job never sent and refused is `dead` at once, and a relay fee bound to another lane of this node, claimed by this one, goes back to the queue for that lane, no longer `dead`; **a refused job of a source that does not declare `relay_poll_sent` ends at once `consumed` with `unknown: not known whether a transaction was sent; <reason>`** ([declare it](#relay-poll-sent)). | operators; job producers and clients | on `unknown:`, look in the event feed at finality for the operation before signing again. Under `EXPIRY_UNREAD`, use an endpoint that serves the read: a NEAR node with the final block's state, CometBFT RPC for Cosmos, an Aptos fullnode whose answers carry the `X-Aptos-Ledger-*` headers, an algod with simulation. Under `LANE_JOURNAL_FULL`, look at why the lane's transactions do not settle (the endpoint, the gas coins) before touching the journal file; removing an entry by hand may lock its coin until the epoch ends |
| <a id="policy-refusals"></a>Branch `node-sui-epoch` (BUILT for every lane; [NODE-LANE-0009](submit-lanes.md#NODE-LANE-0009); UNAUDITED): **`dead` by the node's own policy now says that what the subject signed is unused.** A job that this node refuses to relay (a token it does not serve, a contract of another chain, a fee it does not take) may have been landed by another relayer. Its one-shot mark is read before it ends: the nonce of an operation, a relay fee or an account owner's call; the record of an order (a wrap order, a liquidity order) or of a chat or vault write; the nullifier or the link record of a pool operation. It is read at the latest block, where an earlier build read the state that holds the pool too and could end a job of its own while that job's transaction still waited. Used, `consumed`; unused, `dead` with the refusal, as before; unused at that block but used by a transaction that waits in the network, on the EVM and Hedera lanes: `queued` under `SEND_PENDING`, looked at again after 10 s, no attempt counted, until that transaction lands (`consumed`) or leaves the pool (`dead`), or the job's deadline; no reading of it (the contract answers none, or needs more than 1,000,000 gas), `consumed` with `unknown: <refusal>; <view>: <what came back>`. A relay fee has two, its own and that of the call it carries: the error says which one is used. While the read fails the job stays `queued`, with the refusal in its error, and is looked at once a minute, with no limit. So does a job whose contract no endpoint answers for (its kind, its chain, the domain of a wrap order's underlying, its simulation), up to its deadline; a contract that halts or loops within the gas of a read (10,000,000; a mark's 1,000,000) has answered, and its job ends. Cancels, registry writes and unsigned calls have no mark, and a second one changes nothing: they end `dead` as before. **Everything else that this node cannot read ends `consumed` with `unknown:`, no longer `dead`, before its deadline and past it:** a fill of many orders, an entry or a job kind of another release, a service that is not configured here; past the deadline the error is `unknown: expired before submit; no record of this kind tells whether another sender landed it; not sent by this node`, or the same with `SEND_WINDOW_CLOSED`. `UA_KEY_NOT_CACHEABLE` is `dead` only where the nonce reads unused. **The same on every lane for a job whose payload reads and which the node refuses by its content** (`payee_fee`, a pay's hex `meta`, an entry of the other job kind, an `op.kind` or a job kind of another release, `token` or `signature` beside an `op`, `PAY_META_MISMATCH`, `ENTRY_RETIRED`, a token this node is not configured for, a deadline past GRAM's `LANE_TTL`), reported as `bad payload: <reason>` until now without a look at the nonce. On NEAR, Cosmos, Algorand, Aptos, Solana, Sui and GRAM the nonce is the payment's lane, a relay fee's payment too; the mark of the call that a relay fee carries is not read there, and on Soroban it is what a `ua_metatx` leaves (its payment's record or its lane) or the host's nonce entry of a `signed_op`, also of a contract that this node does not serve; that entry has no reading past its last ledger, and none where the contract is not on this network. The signed operation decides which nonce is read, never the job's `op_kind`. A relay fee on GRAM, or a well-formed one through NEAR's router, has no reading, since a refunded relay uses the nonce too: refused by its content or its simulation it is `consumed`, `unknown:`, no longer `dead`. A payload of another network, on Sui one whose account does not exist here, or on Algorand, Aptos and Solana of another contract than the job's or the program's, has no nonce this chain can tell: `consumed`, `unknown:`. **A payload that this build does not decode** (a label version, a field or trailing bytes of another release) is no longer `dead` either: `consumed`, `unknown:`, or by its nonce where the EVM lane and Hedera can still tell it. Only a job that carries no operation at all (no `op`, or one with nothing in it) is `dead` with nothing read. A contract's answer over 64 KiB (NEAR, Cosmos, GRAM) or nested over 64 levels is no reading; on GRAM a job never sent waits for a getter that answers with an error status (429, 502, 503 and 504 excepted, which are the endpoint's) until its own deadline. **Held jobs and the pull path:** a held job takes no place of a poll in the node's own queue, however many there are; on the legacy pull path fifty held jobs hide those behind them, because that source hands out its 50 oldest rows and the node cannot ask past them, one more reason to move producers to the own queue | every client that reads a refusal from a job's `dead`; a payer of a pool note above all, who would have paid again from another note | read `consumed` for a refused job as "the nonce or the record is used", perhaps by another operation (a cancel, another payment): look for the job's own digest in the event feed before deciding. For an operation with an envelope `landed_elsewhere` is that digest seen; `superseded` is another one, and the contract is of the kind and the chain that the job names (the node reads both); `unknown` is everything else, a job that leaves its `contract` out on a PQZ or Zether token among them. Each is a label of the newest blocks, read at the head: sign the payment again only when the feed, at finality, shows no event of its digest by `valid_until + grace + 1 h` ([NODE-GEN-0006](README.md#NODE-GEN-0006)). For the others the error is `unknown: <view> says that it is used`. `the inner call is used` on a relay fee: the call may have landed without the fee; `the relay fee's mtxNonce says that it is used`: this relay cannot land, read the inner call's own state. A job that stays `queued` with a view's name (`mtxNonce:`) in its error names an endpoint that does not answer; a job source that counts attempts does not count this put-back, or it would end a job whose mark nobody read |
| <a id="payment-from-state-views"></a>Payment from state (contracts, SDK and node BUILT; UNAUDITED): **token views of this release answer another shape, and some are gone.** New last fields: `legOf` (`disableReason`), `order` (`orderId`, `documentHash`, `reasonRef`), `freezeOf` (`ref`, `refAct`), `regulatedConfig` (`pauseRef`, `pauseAct`), `poolDeposit` and `poolDeposits` (`excludeRef`), the PQZ `poolLink` (`proofHash`, `pqzVerifierEpoch`), `taxConfig`, `confTaxClass`, `confMinAmt` and `confFeeFloors` (the version of the words in force). `taxedEntry` also holds the versions and the fees of the landing. Gone: `taxedCreditAt` (now `creditAt`, for every transfer; [PFS-0001](../superpowers/specs/2026-12-27-payment-from-state.md#PFS-0001)) and `taxedFeeOf` (now in `taxedEntry`; [PFS-0015](../superpowers/specs/2026-12-27-payment-from-state.md#PFS-0015)). `proofStore` takes 0 and 1 only: 2 is `ProofStoreInvalid` at a creation and at `setProofStore`. `IRegulatedToken`'s ERC-165 id is `0xde077462` | operators of a node with a DEX venue or a `compliance_registry`; whoever reads these views | run a node of the same release as the tokens. The venue halts the markets of a regulated token whose id it does not know, logs `alert = "REGULATED_INTERFACE_UNKNOWN"` at load and refuses its orders by that name: it is never served as a plain token. A reader of its own decodes the new shapes; a zero `documentHash` or `disableReason` is "none given"; `proofStore = 2` leaves a creation's config |
| <a id="expiry-family-endpoints"></a>PLANNED, not built ([NODE-LANE-0009](submit-lanes.md#expiry-family-read)): **what the families' read that ends a job by time needs of an endpoint.** GRAM: `/api/v2/getAddressInformation` and `/api/v2/runGetMethod` with `seqno` on the node's TON Center endpoint (a v3 indexer alone does not serve them) | operators of GRAM chains | without them a GRAM job that was sent and passes its deadline is held `queued` under `EXPIRY_UNREAD` and takes a place of the pull path's 50; one never sent ends `consumed` with `unknown:` |

<a id="supply-caps"></a>**Lowering a supply cap** (BUILT, build 3zb + 3zc; [CTR-GOV-0030](../decisions/CTR-GOV-0030.md),
[supply caps](../contracts/token-wrappers.md#supply-caps)). A pending lower `maxSupply` or `maxWrapSupply` binds nothing before
its apply (owner O4), and its floors are checked at the apply: anyone who wraps above the pending value before `eta` and holds
through the window makes the apply revert (`MaxSupplyBelowSupply` / `MaxWrapSupplyBelowWrapped`), and the minter's mint does the
same to `maxSupply`. The admin's remedies, before or during the delay:
A cap setter's job that waits `queued` (`GrantNotReady(31, …)` before `eta`, or a floor at the apply) is the admin's own
signed op and still lands later: if the admin meanwhile proposes another value, the held op then lands as a new proposal of
its own value and replaces it, restarting the clock. Before proposing another value, cancel the held op's nonce
(`mtxCancelNonce` on the router's lane).

| Token | At once |
|---|---|
| a hybrid with bit 25 `WRAP_LIMIT` | a token-wide wrap limit (tightening the wrap side applies at once, [CTR-TOK-0031](../contracts/token-wrappers.md#CTR-TOK-0031)) |
| a hybrid with bit 26 `WRAP_LIST` | turn the wrapper list on (applies at once) |
| a hybrid with a minter | `revokeRole(1, minter, chainUid_)` or narrow its grant (at once), or `disableFeature(1, chainUid_)` |
| any wrapped kind with bit 4 `WRAP_DISABLEABLE` | the guardian's `disableWrap(u, reason, chainUid_)` of a leg: one-way; a pure wrap has no bits 25 / 26, so this is its only answer |

To lower `maxSupply` under the current `maxWrapSupply`, lower `maxWrapSupply` first (both may be pending together); a raise of
both applies `maxSupply` first. No cancel entry: propose the current value to replace an unwanted pending.

Alerts: the indexer marks `alert` on `OrderRecorded`, `RelaxProposed`, `AccountFrozen` and `Paused` (BUILT, T35,
`scaas-node/src/indexer.rs` `ALERTS`); an alert on `FeatureDisabled` is SPECIFIED.

## <a id="container-bundle"></a>15. Container bundle

**BUILT, UNAUDITED** ([ARCH-POS-0045](../decisions/ARCH-POS-0045.md); tests: `docker/test_bundle.py` (`static`, `image`), `docker/e2e.sh` (beside a stock Nethermind copy: the three modes, the negatives, a verdict accepted and refused, a relayed debit through the node); plan
[2026-12-16-node-verifier-docker](../superpowers/plans/2026-12-16-node-verifier-docker.md)). `docker/` holds one compose
bundle of two images: the node's and the PQZ verifier service's. They are two containers and two trust roles
([the PQZ verifier](#pqz-verifier)); the bundle only starts them together.

- **Start.** From the repository root, each service by its own profile: `docker compose -f docker/docker-compose.yml
  --profile node up -d` starts the node alone, `--profile verifier` the verifier alone, both profiles both
  (`COMPOSE_PROFILES` in the git-ignored `docker/.env`, made from the committed example, may hold `node`, `verifier`
  or `node,verifier`). Neither service waits for or requires the other. The store is created once, before the first start, by the node's own
  `store init` run as a one-off container; the node never creates it. It lives in the node's named volume:
  `down -v` removes it with every job it held, so the bundle stops with `down` alone. The node needs its `[external_pull]` endpoint
  today: the gateway needs `submit`, `submit` the legacy pull path ([NODE-JOB-0010](job-api.md#NODE-JOB-0010)), and the node
  reads that endpoint before its listeners bind. The bundle's node sample therefore runs gateway + submit on the
  legacy pull path, with the admin listener and `/healthz` as its health check (owner 2026-12-16,
  [ARCH-POS-0045](../decisions/ARCH-POS-0045.md)). That sample is transitional: the node depends on no ERP
  ([ARCH-POS-0005](../decisions/ARCH-POS-0005.md)), and once the node's own queue
  ([NODE-JOB-0021](job-api.md#NODE-JOB-0021)) replaces the pull path the default sample is gateway-only, with no
  `[external_pull]`.
- **Configuration.** Each service reads its own file, mounted read-only (a host path that does not exist stops
  `up`): the node's `node.toml` ([node.example.toml](../../scaas-node/node.example.toml)) with its optional fee file
  beside it ([NODE-JOB-0037](job-api.md#NODE-JOB-0037); mounted only by the override `docker/docker-compose.fee.yml`, so a
  `node.toml` naming `fee_file` without it stops at `FEE_FILE_MISSING`), the verifier's `pqz-verifier.toml`
  ([pqz-verifier.example.toml](../../scaas-pqz-verifier/pqz-verifier.example.toml)). Both name a **list** of RPC
  nodes ([ARCH-POS-0015](../decisions/ARCH-POS-0015.md)); the bundle has no single-URL shortcut. When both run, the node reaches the
  verifier by its service name on the bundle's own network, as one entry of `[pqz_verifier] endpoints`. Each
  listener is published on the host's loopback only; wider exposure is the operator's reverse proxy.
- **The verifier's key** (BUILT, UNAUDITED, [VS-0014](../superpowers/specs/2026-11-30-pqz-verifier-service.md#VS-0014);
  tests named there) is post-quantum, `mldsa65` by default, from its keystore or from a BIP-39 seed in a secret file
  (the seed file is the operator's path: a tool makes, caches and registers its key; the keystore source has no such
  tool yet). The bundle's committed seed override grants the seed file to the verifier in place of the keystore and
  its password. The verifier starts only when its UA is registered with this key and, where the chain needs it, its
  expanded key cached; it refuses a `secp256k1` key without its setting. That seed is made
  for the verifier and used for nothing else: never a person's wallet seed, never the node's lane mnemonic.
  <a id="pq-kind-path"></a>**Its key follows its own kind's path** (owner 2026-12-21,
  [ARCH-POS-0044](../decisions/ARCH-POS-0044.md)'s Change of that day; BUILT, a check of built behaviour that found
  no bug: `754ca7e47`, `scaas-pqz-verifier/tests/usable.rs`'s `the_cache_follows_the_key_s_own_kind`; UNAUDITED;
  [spec](../superpowers/specs/2026-12-21-pq-kind-path.md) §6): a chain may put an ML-DSA kind on its precompile or on
  the registry's cache, each kind for itself ([accounts.md](../contracts/accounts.md#pq-kind-path)). "Where the chain
  needs it" above is read from the registry's verifier of the key's own kind (`mldsa65` by default, or `mldsa44`),
  never from another ML-DSA kind's path or from a chain profile: on the cache the key must be cached and a verdict's
  check runs under the kind's cached cap (5,950,000 for `mldsa65`); on the precompile no cache is needed.
- **Secrets.** The committed files hold names only. The verdict keystore and its password are two secret files mounted
  into the verifier container only; the verifier's environment names the password file and never holds the
  password; the node's lane keystore and its
  variables are the node's only. Neither container can read the other's. Compose mounts a file secret by bind mount
  with the host file's owner and mode (its `uid`, `gid` and `mode` keys do nothing for a file), so each secret file
  is owned by the uid its service runs as, with mode 0400, and the verifier's and the node's secret files are
  different paths. The verifier refuses at start a password or seed file with any group or other permission bit
  (the mode in the container is the host file's). The node's own secrets that stay variables (the gateway secret,
  the lane keystore's passphrase, the pull path's API key that `relay_api_key_env` names: unset, the node does
  not start; set but empty, the secret is refused, the keystore does not open, the empty key is refused 401) sit in `docker/.env`, mode 0600, and show in `docker inspect` of the node container.
- **Limits and health.** Each service runs as a fixed non-root user on a read-only root file system, with a memory
  and a CPU limit, a restart policy `on-failure` with a bounded count over the container's life (a start that fails closed does not
  loop), Docker's init as PID 1, and a health check that turns healthy only after the process passed its start
  checks and accepts on the container's own address (the node: [NODE-OPS-0001](#NODE-OPS-0001); the verifier: its
  self-test and its pinned chain reads).
- **Logs.** Both write to stdout; [NODE-OPS-0010](#NODE-OPS-0010) binds the node's lines, and the bundle bounds each
  container's log by size.
- **Images.** Built locally with a memory cap and limited jobs, never pushed to GitHub
  ([ARCH-POS-0027](../decisions/ARCH-POS-0027.md)). The verifier image is one per parameter set (`PQZ_SET`); a build
  whose PQZ library is not the reviewed one of its set fails.
