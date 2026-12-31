# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Tasks 27, 29, 30 and 31 (the auditor's read of a deposit, a preview's traces, the watch's pause, the events; ZAP-0074,
# BCF-0005, BCF-0006, ZAP-0078).
_D = "clients/scaas-sdk/src/confidential/pool_deposit.rs"
_N = "clients/scaas-sdk/src/confidential/pool_notes.rs"
_Q = "clients/scaas-sdk/src/confidential/pool_ragequit.rs"
_W = "clients/scaas-sdk/src/watch.rs"
_S = "clients/zether-prover/src/state.rs"
_REF = sdk_test("--lib watch::wasm_preview::no_watch_read_during_a_refused_preview_until_acknowledged", POOL)
_UA = "cd clients/ua-rs && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline --features vectors --test zether_pool_link_read"
TASKS["31"] = [
    ("watch-not-paused", [(_W, "        self.held.store(self.pauses.load(SeqCst), SeqCst);", "        self.held.store(false, SeqCst);")], _REF, "no_watch_read_during_a_refused_preview_until_acknowledged"),
    ("native-watch-pauses", [(_W, "        self.held.store(self.pauses.load(SeqCst), SeqCst);", "        self.held.store(true, SeqCst);")], sdk_test("--lib watch::wasm_preview::native_watch_reads_on_time_during_a_preview", POOL), "reads after a preview"),
    ("pause-ends-at-prepares-return", [(_Q, "            .spawn(async move { reviewed(&sdk, ragequit(&sdk, req).await?).await })", "            .spawn(async move {\n                let r = async { reviewed(&sdk, ragequit(&sdk, req).await?).await }.await;\n                sdk.preview.end();\n                r\n            })")], _REF, "its return ended the pause"),
    ("payment-kept-at-the-prepare", [(_D, "            .spawn(async move { reviewed(&sdk, deposit_public(&sdk, req).await?).await })", "            .spawn(async move {\n                let p = reviewed(&sdk, deposit_public(&sdk, req).await?).await?;\n                keep(&sdk, &p).await?;\n                Ok(p)\n            })")], sdk_test("--lib confidential::pool_deposit::tests::cancelled_pool_preview_leaves_nothing", POOL), "cancelled_pool_preview_leaves_nothing"),
    ("event-of-a-hidden-set", [(_N, "    if !at.hidden() {\n        for (root, change)", "    if true {\n        for (root, change)")], sdk_test("--lib confidential::pool_notes::tests::state::hidden_set_scan_emits_nothing", POOL), "a hidden set's"),
    ("deposit-of-another-transfer", [(_S, "    if e.entry_ref != reference || e.single || e.second.is_some() {\n        return Err(\"not the deposit's transfer\"", "    if e.single || e.second.is_some() {\n        return Err(\"not the deposit's transfer\"")], _UA, "another reference"),
]
