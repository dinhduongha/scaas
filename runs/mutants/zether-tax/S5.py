# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the runner, which runs this file in its namespace)
"""The last contract rows before the measurement: R6-14 (the taxed verifier's id at publication), PQZ S1-01 (the zero auditor) and
PQZ S1-02 (the token as the outer fee's recipient at a fee of 0)."""

_TXL = f"{EVM}/src/zether/ZetherTaxLib.sol"
_PST = f"{EVM}/src/pqz/PqzStateLib.sol"
_MPL = f"{EVM}/src/metatx/MtxPipelineLib.sol"
_IDQ = forge("test/v2/Factory.t.sol", "test_env_taxVerifierIdUnanswered")
_ZERO = forge("test/pqz/PqzThreeKeys.t.sol", "test_config_zeroAuditor_everyKeyClass")
_FEE0 = forge("test/ua/UALedger.t.sol", "test_feeRecipientTokenItself_feeZero")
_ID = "if (!ok || id.length != 32 || bytes32(id) != PSID_TAX)"
_CALL = "        if (feeTo == address(this)) revert IERC20MetaTx.TransferToSelf();\n        if (fee != 0) {\n"
_TYPED = "        if (fm != FeeMode.NONE && feeTo == address(this)) revert IERC20MetaTx.TransferToSelf();\n        if (fee != 0) {\n"
_IN = "        if (fee != 0) {\n            if (feeTo == address(this)) revert IERC20MetaTx.TransferToSelf();\n"

TASKS["S5"] = [
    ("an-id-call-that-fails-taken", [(_TXL, _ID, "if (id.length != 32 || bytes32(id) != PSID_TAX)")], _IDQ, "reverts with the id"),
    ("an-id-of-two-words-taken", [(_TXL, _ID, "if (!ok || bytes32(id) != PSID_TAX)")], _IDQ, "two words"),
    ("the-zero-auditor-on-an-own-key", [(_PST, "(!c.pqzOwnKey || a == 0)", "!c.pqzOwnKey")], _ZERO, "next call did not revert"),
    ("the-self-call-s-token-behind-the-fee", [(_MPL, _CALL, _IN)], _FEE0, "self-call: the token"),
    ("the-typed-token-behind-the-fee", [(_MPL, _TYPED, _IN)], _FEE0, "typed: the token"),
    ("the-typed-token-under-no-fee-mode", [(_MPL, "fm != FeeMode.NONE && feeTo", "feeTo")], _FEE0, "typed: the token"),
]
