# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The B7 review's fix round R1 (scratchpad review of 2026-12-21; ARCH-POS-0037): one mutant per new check, loaded by
runs/2026-12-04-public-wraps-mutants.py. Each mutant puts back the reviewed code's form of one check and names the test
that must kill it; its expected text is that test's failure header. The SDK's write-ahead row (review Codex C-3) has no
crash-injection test: its mutant drops the operation id from the result only. UNAUDITED tooling."""

PW = "clients/scaas-sdk/src/wallet/public_wraps.rs"
SUBMIT = "scaas-node/src/submit.rs"
ABI = "scaas-node/src/abi.rs"
DB = "smartcontracts/evm/script/DeployBase.sol"
PG = "smartcontracts/evm/script/pqz/PublishGuard.sol"
REL_T = "test_release_refusesAHooklessWrapCandidate"
PG_T = "test_wrapHooks_holdsTheCandidateToTheFactorysReads"

FEATURES = (
    "vault,account,wallet,zether,pqz,pqz-set-n2304-kmax4096,dex,admin,classical-roots,app-core,pqchat-records,near,"
    "algorand,cosmos,aptos,solana,soroban,sui,ton"
)


def sdk(test):
    return (
        f'"$CAPPED" cargo test --locked --manifest-path clients/scaas-sdk/Cargo.toml --features {FEATURES} '
        f"--test public_wraps -- --exact {test}"
    )


def node(test):
    return f'cd scaas-node && CAPPED_MEM=6G "$CAPPED" cargo test --lib -- --exact {test}'


def dies(test):
    return f"---- {test} stdout ----"


def s(name, file, old, new, test):
    return (name, [(file, old, new)], sdk(test), dies(test))


def n(name, file, old, new, test):
    return (name, [(file, old, new)], node(test), dies(test))


NATIVE = "the_native_coin_reads_18_decimals_and_one_word_is_required"
LYING = "under_majority_a_lying_block_gas_limit_does_not_turn_the_default"
MALFORMED = "a_malformed_successful_simulation_sends_nothing"
STICKY = "the_action_runs_by_the_sticky_read_where_pinned_reads_are_not_trusted"
KEY = "no_key_kind_reads_one_word_on_the_release_envs_registry"
POOL = "pool_read_on_the_regulated_kinds_and_refused_for_a_foreign_token"
NAMED = "each_named_refusal_maps_to_its_result"
FLOOR = "after_a_receipt_no_round_reads_a_block_below_it"
THREE = "three_in_one_send_at_the_direct_send_limit"
FACTS = "release_deprecated_and_rate_mismatch_are_warned"

GUARD_T = "submit::tests::a_guard_refusal_waits_for_a_live_public_wraps_send"
KEY_T = "submit::tests::a_recovered_send_above_the_pending_nonce_keeps_its_call_key"
ONE_T = "submit::tests::one_public_wraps_send_in_flight_per_underlying_and_kind"
NOT_MADE_T = "submit::tests::a_send_not_made_counts_an_attempt"
RET_T = "submit::tests::a_malformed_simulated_return_puts_the_job_back"
ABI_T = "abi::tests::public_wraps_release_refusals_decode_by_name"

MUTANTS = [
    s("R1-F1-native-called", PW, "    let decimals = if u == [0; 20] {\n", "    let decimals = if false {\n", NATIVE),
    s("R1-F3-first-word", PW, ".filter(|w| b.len() == 32 && w[..31]", ".filter(|w| w[..31]", NATIVE),
    s("R1-C1-failover-gas", PW, "let gas = cap.min(pool.gas_limit_at(&at).await?);",
      "let gas = cap.min(pool.block_gas().await.map(|b| b.limit).unwrap_or(0));", LYING),
    s("R1-CF1-deciding-any-success", PW, "Call::Ok(b) if f::decode_created_public_wraps(&b).is_err() =>",
      "Call::Ok(b) if b.len() > usize::MAX - 1 =>", MALFORMED),
    s("R1-CF1-round-any-success", PW, "if matches!(&c, Call::Ok(b) if f::decode_created_public_wraps(b).is_err()) {",
      "if false {", MALFORMED),
    s("R1-C3-pinned-first-read", PW, "let first = if pool.pinned_reads() {", "let first = if true {", STICKY),
    s("R1-F2-key-any-length", PW, "Ok::<_, ReadError>(r.await?.filter(|b| b.len() == 32).and_then(|b| w32(&b, 0)))",
      "Ok::<_, ReadError>(r.await?.and_then(|b| w32(&b, 0)))", KEY),
    s("R1-F2-env-registry-unread", PW, ".filter(|b| arg(b, 0) == Some(32))", ".filter(|b| arg(b, 0) == Some(33))", KEY),
    s("R1-E2-regulated-no-pool", PW, "if !(2..=5).contains(&kind) && !(10..=13).contains(&kind) {",
      "if !(2..=5).contains(&kind) {", POOL),
    s("R1-C8-version0-no-pool", PW, "                        if version == 0 {\n",
      "                        if false {\n", POOL),
    s("R1-E8-underlying-invalid-raw", PW, '"UnderlyingConfidential" | "DecimalsUnreadable" | "UnderlyingInvalid" =>',
      '"UnderlyingConfidential" | "DecimalsUnreadable" =>', NAMED),
    s("R1-C4-behind-receipt", PW, "                        if at.number < floor {\n",
      "                        if false {\n", FLOOR),
    s("R1-C3-op-id-dropped", PW, "                    ops.push(op.clone());\n", "", THREE),
    s("R1-E4-pool-fact-false", PW, "        x if x <= U256::from(1) => x == U256::from(1),\n",
      "        x if x <= U256::from(1) => false,\n", FACTS),
    n("R1-B2-guard-first", SUBMIT, "Err(Refusal::Policy(reason)) if public_wraps_call(&w).is_some() => {",
      "Err(Refusal::Policy(reason)) if false => {", GUARD_T),
    n("R1-G3-gap-fill-no-key", SUBMIT, "            if s._guard.is_none() {\n                s._guard = g;\n            }\n", "",
      KEY_T),
    n("R1-B4-read-before-wait", SUBMIT, "        if self.digests.contains(&w.call_key()) {\n",
      "        if false {\n", ONE_T),
    n("R1-B4-not-made-uncounted", SUBMIT,
      'format!("the send was not made (see the lane log); sends made {sends:?}")',
      'wait(&sends, "the send was not made (see the lane log)".into())', NOT_MADE_T),
    n("R1-G3F-prefix-kept", SUBMIT, "    if reason.starts_with(PUBLIC_WRAPS_PENDING) {\n        return format!",
      "    if false {\n        return format!", NOT_MADE_T),
    n("R1-B6-malformed-dead", SUBMIT,
      "decode_created_public_wraps(&ret) {\n            return self\n                .requeue(",
      "decode_created_public_wraps(&ret) {\n            return self\n                .fail(", RET_T),
    n("R1-B1-name-missing", ABI, "        error PublicWrapNeedsPool();\n", "", ABI_T),
    ("R1-D2-release-skips-hook-check",
     [(DB, "        _requireWrapHooks(f, kind, code, implArgs);\n        address at = f.deployTokenImplementation(",
       "        address at = f.deployTokenImplementation(")],
     forge("test/v2/PublicWrapsDeploy.t.sol", REL_T, "v2"), REL_T),
    ("R1-D7-gas-unbounded",
     [(PG, 'impl.staticcall{gas: 30_000}(abi.encodeWithSignature("publicWrapGas()"))',
       'impl.staticcall(abi.encodeWithSignature("publicWrapGas()"))')],
     forge("test/factory/PublishGuardHooks.t.sol", PG_T, "factory"), PG_T),
    ("R1-D7-shape-unchecked",
     [(PG, "if (offset != 32 || len == 0 || len > r.length || r.length != 64 + (len + 31) / 32 * 32) return WRAP_HOOKLESS;",
       "if (len == 0) return WRAP_HOOKLESS;")],
     forge("test/factory/PublishGuardHooks.t.sol", PG_T, "factory"), PG_T),
]
