# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task A7's mutants (plan 2026-12-04-public-wraps: the node row and lane, PWR-0014), loaded by
runs/2026-12-04-public-wraps-mutants.py. M17's guard forms (the row on another contract kind or another target, the target
check skipped for a relay inner call) and the row's bounds; the lane's forms (M17's pre-read and simulation, M35, M40's
estimate half) follow below them. Each runs one node test; its expected text is the killing test's failure header.
UNAUDITED tooling."""

GUARD = "scaas-node/src/guard.rs"
TYPED = "scaas-node/src/typed.rs"


def node(test):
    return f'cd scaas-node && CAPPED_MEM=6G "$CAPPED" cargo test --lib -- {test}'


def dies(test):
    return f"---- {test} stdout ----"


G_TEST = "guard::tests::a_public_wraps_job_runs_only_on_the_configured_token_factory"
T_TEST = "typed::tests::create_public_wraps_row_builds_the_vector_calldata"

MUTANTS = [
    ("PW-A7-M17-another-target",
     [(GUARD, "        return f.token_factory;\n", "        return true;\n")],
     node(G_TEST), dies(G_TEST)),
    ("PW-A7-M17-relay-inner-target-skipped",
     [(GUARD, "let rule = Rule::OpenFactory;\n                if allowed(rule, &self.facts(chain, target, rule).await?) {",
       "let rule = Rule::OpenFactory;\n                if true {")],
     node(G_TEST), dies(G_TEST)),
    ("PW-A7-M17-another-contract-kind",
     [(TYPED, 'const OF: &[&str] = &["open_factory"];', 'const OF: &[&str] = &["open_factory", "factory"];')],
     node(T_TEST), dies(T_TEST)),
    ("PW-A7-flag-default-on",
     [(GUARD, 'relay_unsigned_public_wraps: match cfg.params.get("relay_unsigned_public_wraps") {\n                None => false,',
       'relay_unsigned_public_wraps: match cfg.params.get("relay_unsigned_public_wraps") {\n                None => true,')],
     node(G_TEST), dies(G_TEST)),
    ("PW-A7-wrap-kind-token-kind-accepted",
     [(TYPED, ".is_none_or(|(k, _)| k > U256::from(1))", ".is_none_or(|(k, _)| k > U256::from(5))")],
     node(T_TEST), dies(T_TEST)),
]

# the lane's forms (PWR-0014 steps 1-4): M17's pre-read and simulation, M35's forms of 2026-12-07, M40's estimate half;
# each killed by one lane test (the mocked-RPC harness), the store's or the own queue's
SUBMIT = "scaas-node/src/submit.rs"
CHAIN = "scaas-node/src/chain.rs"
SQLITE = "scaas-node/src/store/sqlite.rs"
OWNQ = "scaas-node/src/external_pull.rs"
L_READS = "submit::tests::a_public_wraps_job_reads_checks_and_simulates_before_any_send"
L_LIMIT = "submit::tests::a_public_wraps_job_makes_the_three_in_one_send_at_the_direct_send_limit"
L_THREE = "submit::tests::a_public_wraps_job_makes_three_sends_across_restarts"
L_LATE = "submit::tests::a_public_wraps_job_past_its_deadline_waits_for_its_send"
L_ENDS = "submit::tests::a_public_wraps_job_ends_by_the_simulation_after_its_send"
L_ONE = "submit::tests::one_public_wraps_send_in_flight_per_underlying_and_kind"
S_STORE = "store::tests::public_wraps_sends_hold_a_cancel_and_put_backs_count_no_attempt"
O_PUT = "external_pull::tests::a_public_wraps_put_back_counts_no_attempt"

MUTANTS += [
    ("PW-A7-M17-pre-read-skipped",
     [(SUBMIT, "if let Err(why) = public_wraps_checked(factory, &underlying, &first) {",
       "if let Err(why) = Ok::<_, String>(&first) {")],
     node(L_READS), dies(L_READS)),
    ("PW-A7-M17-address-check-dropped",
     [(SUBMIT, "if a != [0; 20] && public_wrap_address(", "if false && public_wrap_address(")],
     node(L_READS), dies(L_READS)),
    ("PW-A7-M17-simulation-skipped",
     [(SUBMIT, "        let read = self\n            .chain\n            .call_then_view(factory, w.data.clone(), limit, view, complete)\n            .await;",
       "        let _ = (view, complete);\n        let read: std::result::Result<(std::result::Result<Bytes, String>, Option<Bytes>), SimError> =\n"
       "            Ok((Ok(Bytes::from(vec![0u8; 96])), None));")],
     node(L_READS), dies(L_READS)),
    ("PW-A7-M35-first-read-answered",
     [(SUBMIT, "return match public_wraps_checked(factory, &underlying, &second) {",
       "return match public_wraps_checked(factory, &underlying, &first) {")],
     node(L_READS), dies(L_READS)),
    ("PW-A7-M35-second-read-not-pinned",
     [(CHAIN, "p.call(TransactionRequest::default().with_to(to).with_input(view))\n                                    .block(block)\n",
       "p.call(TransactionRequest::default().with_to(to).with_input(view))\n")],
     node(L_READS), dies(L_READS)),
    ("PW-A7-M35-complete-by-revert-ignored",
     [(SUBMIT, 'let complete = |r: &str| r.starts_with("PublicWrapsComplete");', "let complete = |_: &str| false;")],
     node(L_READS), dies(L_READS)),
    ("PW-A7-M35-send-count-in-memory",
     [(SUBMIT, "if rows.len() >= PUBLIC_WRAPS_SENDS {", "if self.inflight.len() >= PUBLIC_WRAPS_SENDS {")],
     node(L_THREE), dies(L_THREE)),
    ("PW-A7-M35-a-fourth-send",
     [(SUBMIT, "const PUBLIC_WRAPS_SENDS: usize = 3;", "const PUBLIC_WRAPS_SENDS: usize = 4;")],
     node(L_THREE), dies(L_THREE)),
    ("PW-A7-M35-job-mined-at-first-receipt",
     [(SUBMIT, "        let send = Work {\n            job_id: None,\n", "        let send = Work {\n            job_id: w.job_id,\n")],
     node(L_THREE), dies(L_THREE)),
    ("PW-A7-M35-dead-while-a-send-unsettled",
     [(SUBMIT, "if let Some(r) = rows.iter().find(|r| r.state.is_live()) {",
       "if let Some(r) = rows.iter().find(|r| r.state.is_live() && false) {")],
     node(L_LATE), dies(L_LATE)),
    ("PW-A7-M35-expiry-not-checked",
     [(SUBMIT, "        if w.envelope_until < now() {\n            return self\n                .fail(&w, format!(\"expired before submit; sends made",
       "        if false {\n            return self\n                .fail(&w, format!(\"expired before submit; sends made")],
     node(L_LATE), dies(L_LATE)),
    ("PW-A7-M35-failed-send-resent",
     [(SUBMIT, "if let Some(r) = rows.iter().find(|r| r.state == State::Reverted) {",
       "if let Some(r) = rows.iter().find(|r| r.state == State::Reverted && false) {")],
     node(L_ENDS), dies(L_ENDS)),
    ("PW-A7-M35-race-lost-ends-with-error",
     [(SUBMIT, "            Ok((Err(_), Some(second))) => {",
       "            Ok((Err(_), Some(second))) if !rows.iter().any(|r| r.state == State::Reverted) => {"),
      (SUBMIT, "            Ok((Err(r), None)) => return", "            Ok((Err(r), _)) => return")],
     node(L_ENDS), dies(L_ENDS)),
    ("PW-A7-M35-two-in-flight-per-underlying-and-kind",
     [(SUBMIT, "let Some(g) = self.digests.try_acquire(w.call_key()) else {",
       "let Some(g) = self.digests.try_acquire(B256::repeat_byte(self.next as u8)) else {")],
     node(L_ONE), dies(L_ONE)),
    ("PW-A7-M35-cancel-accepted-while-a-send-unsettled",
     [(SQLITE, "(state, published) if unsettled > 0 => Cancel::TooLate {",
       "(state, published) if unsettled > 99 => Cancel::TooLate {")],
     node(S_STORE), dies(S_STORE)),
    ("PW-A7-M35-send-journaled-for-a-job-not-leased",
     [(SQLITE, "            if s.as_deref() != Some(Leased.as_str()) {\n                return Ok(None);",
       "            if s.is_none() {\n                return Ok(None);")],
     node(S_STORE), dies(S_STORE)),
    ("PW-A7-M35-put-back-counted-store",
     [(SQLITE, "        .bind(i64::from(f.uncounted))\n", "        .bind(0i64)\n")],
     node(S_STORE), dies(S_STORE)),
    ("PW-A7-M35-put-back-counted-own-queue",
     [(OWNQ, "            uncounted: to == State::Queued\n", "            uncounted: to == State::Dead\n")],
     node(O_PUT), dies(O_PUT)),
    ("PW-A7-M40-estimate-limit",
     [(SUBMIT, "        let gas = limit;\n",
       "        let gas = self.chain.simulate(factory, w.data.clone()).await.unwrap_or(limit);\n")],
     node(L_LIMIT), dies(L_LIMIT)),
]
