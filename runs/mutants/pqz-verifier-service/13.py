# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 13: the pool entries of VS-0003's map: the op byte, the signature's field, the proof system by entry (D-V1, D-V13)."""

_L = f"{SVC}/src/lib.rs"


def _m(name, old, new, test):
    return (name, [(_L, old, new)], svc("lean_pool_map", test), test)


TASKS["13"] = [
    _m(
        "pool-entry-uses-the-value-psid",
        "self.read(at, t.at, IPqzPool::poolPsidCall {}).await?",
        "self.read(at, t.at, IPqzToken::proofSystemIdCall {}).await?",
        "pool_map_row_complete",
    ),
    _m(
        "step-1-uses-the-pool-psid",
        "Plan::Pool(Pool::Hidden(_)) => None,",
        "Plan::Pool(Pool::Hidden(_)) => Some(stmt::pool::OP_POOL_NOTE_IN),",
        "pool_map_row_hidden",
    ),
    _m(
        "withdraw-op-byte-8",
        "Pool::StepASecond(_) => {\n                stmt::pool::OP_POOL_WITHDRAW\n",
        "Pool::StepASecond(_) => {\n                stmt::pool::OP_POOL_NOTE_IN\n",
        "pool_map_row_withdraw",
    ),
    _m(
        "ragequit-field-is-request-sig",
        "Plan::Pool(Pool::Ragequit(_)) => 1,",
        "Plan::Pool(Pool::Ragequit(_)) => 2,",
        "pool_map_row_ragequit",
    ),
    _m(
        "op-17-uses-the-pool-psid",
        "p::OP_POOL_NOTE_OUT_TAX => self.read(",
        "u8::MAX => self.read(",
        "pool_map_row_pay_with_tax",
    ),
]
