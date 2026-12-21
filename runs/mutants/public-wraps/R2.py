# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The B7 review's fix round R2 (owner ruling 2026-12-21 on Codex A-1 and A-3; the Fable re-review of R1, rows R1-1 to
R1-4): one mutant per new check, loaded by runs/2026-12-04-public-wraps-mutants.py. Each puts back the earlier form of
one check and names the test that must kill it; its expected text is that test's failure header. Rows R2-2, R2-4 and R2-5
are the Fable re-review of R2's. UNAUDITED tooling."""

PW = "clients/scaas-sdk/src/wallet/public_wraps.rs"
SUBMIT = "scaas-node/src/submit.rs"
OF = "smartcontracts/evm/src/factory/OpenFactory.sol"
PWC = "smartcontracts/evm/src/factory/PublicWrapConfig.sol"

FEATURES = (
    "vault,account,wallet,zether,pqz,pqz-set-n2304-kmax4096,dex,admin,classical-roots,app-core,pqchat-records,near,"
    "algorand,cosmos,aptos,solana,soroban,sui,ton"
)

SWEEP_T = "test_7_reserveReadAtTheFloor_oneGasSweep"
DEC_T = "test_decimals_oneWordCopied_anOversizedAnswerIsUnreadable"
POOL = "pool_read_on_the_regulated_kinds_and_refused_for_a_foreign_token"
AHEAD = "the_row_is_written_before_the_broadcast_and_a_refused_one_waits_for_no_receipt"
UNREAD_T = "submit::tests::a_guard_refusal_with_unread_send_rows_waits_uncounted"
LANE_T = "submit::tests::the_lane_with_unread_send_rows_waits_uncounted"


def sdk(test):
    return (
        f'"$CAPPED" cargo test --locked --manifest-path clients/scaas-sdk/Cargo.toml --features {FEATURES} '
        f"--test public_wraps -- --exact {test}"
    )


def node(test):
    return f'cd scaas-node && CAPPED_MEM=6G "$CAPPED" cargo test --lib -- --exact {test}'


def dies(test):
    return f"---- {test} stdout ----"


MUTANTS = [
    ("R2-A1-floor-before-cold-read",
     [(OF, "        address impl = _releases[tk][version].implementation;\n"
           "        if (impl.code.length == 0) revert PublicWrapUnsupported(tk, version);\n"
           "        uint256 left = gasleft();\n"
           "        if (left < _PROBE_GAS * 64 / 63 + 5_000) revert ProbeGasLow(left);\n"
           "        (bool ok, bytes memory ret) = impl.staticcall{gas: _PROBE_GAS}(abi.encodeWithSignature(\"publicWrapGas()\"));",
       "        uint256 left = gasleft();\n"
       "        if (left < _PROBE_GAS * 64 / 63 + 5_000) revert ProbeGasLow(left);\n"
       "        (bool ok, bytes memory ret) = _releases[tk][version].implementation.staticcall{gas: _PROBE_GAS}(\n"
       "            abi.encodeWithSignature(\"publicWrapGas()\")\n        );")],
     forge("test/v2/PublicWraps.t.sol", SWEEP_T, "v2"), SWEEP_T),
    # review R2-5: the whole answer copied into memory before the check, as the reviewed `(bool, bytes memory)` form did
    ("R2-A3-whole-answer-copied",
     [(PWC, "            ok := staticcall(gas(), u, 0, 4, 0, 32)\n            n := returndatasize()\n            w := mload(0)\n",
       "            ok := staticcall(gas(), u, 0, 4, 0, 0)\n            n := returndatasize()\n            let p := mload(0x40)\n"
       "            returndatacopy(p, 0, n)\n            w := mload(p)\n")],
     forge("test/factory/PublicWrapDecimals.t.sol", DEC_T, "factory"), DEC_T),
    # the size check apart (the earlier R2-A3 entry, renamed)
    ("R2-A3-size-loosened",
     [(PWC, "if (!ok || n != 32 || w > type(uint8).max) {", "if (!ok || n < 32 || w > type(uint8).max) {")],
     forge("test/factory/PublicWrapDecimals.t.sol", DEC_T, "factory"), DEC_T),
    ("R1-1-class-unread", [(PW, "                        if class == 0 {\n", "                        if false {\n")],
     sdk(POOL), dies(POOL)),
    ("R1-2-rejected-waits", [(PW, 'if r.state != "sent" || r.detail == "BroadcastRejected" {', 'if r.state != "sent" {')],
     sdk(AHEAD), dies(AHEAD)),
    ("R1-3-no-write-ahead",
     [(PW, "                    state::put(&sdk, &row).await?;\n                    let op = row.op.clone();\n",
       "                    let op = row.op.clone();\n")],
     sdk(AHEAD), dies(AHEAD)),
    ("R2-2-lane-unread-counted",
     [(SUBMIT, '                    .pw_wait(&w, wait(&[], format!("send rows unread: {e}")))\n',
       '                    .requeue(&w, format!("send rows unread: {e}"))\n')],
     node(LANE_T), dies(LANE_T)),
    ("R2-4-class-unchecked", [(PW, "                        if class != CLASS_TOKEN {\n", "                        if false {\n")],
     sdk(POOL), dies(POOL)),
    ("R1-4-unread-counted",
     [(SUBMIT, 'self.pw_wait(&w, format!("{PUBLIC_WRAPS_PENDING}: {e}"))\n                            .await',
       "self.requeue(&w, e).await")],
     node(UNREAD_T), dies(UNREAD_T)),
]
