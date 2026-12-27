# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# The stored rows of the PQZ pool (R-7, R-12; op/row.rs), in the build without evm where it holds the rule: that one builds fast.
_ST = "clients/scaas-sdk/src/op/state.rs"
_RT = "op::state::tests::"


def _row_test(name):
    return sdk_test(f"--no-default-features --lib {_RT}{name}", "user-profile,test-hooks")


_ENDS = "a_pqz_pool_row_consumed_ends_by_what_it_spends"
_DROPS = "a_decided_pqz_pool_row_drops_its_proof"
_LANE = "            Some(p) => p.class.lane().is_none(),"
TASKS["S"] = [
    ("spent-note-is-a-spent-nonce", [(_ST, _LANE, "            Some(_) => false,")], _row_test(_ENDS), "FirstSpend"),
    ("spent-nonce-binds-nothing", [(_ST, _LANE, "            Some(_) => true,")], _row_test(_ENDS), "PublicDeposit"),
    (
        "seen-consumed-forgets-the-pqz-pool",
        [(_ST, "{ .. } if !r.spends_note() => Some(End::Consumed),", "{ .. } if r.pool.is_none() => Some(End::Consumed),")],
        sdk_test(f"--lib {_RT}{_ENDS}"),
        "FirstSpend: seen",
    ),
    (
        "decided-row-keeps-its-proof",
        [(_ST, "r.payment.is_some() || r.pqz_pooled();", "r.payment.is_some();")],
        _row_test(_DROPS),
        _DROPS,
    ),
    (
        "live-row-drops-its-proof",
        [(_ST, "            if r.end().is_some() {\n                r.calldata", "            if true {\n                r.calldata")],
        _row_test(_DROPS),
        _DROPS,
    ),
    (
        "stored-row-without-the-pqz-pool",
        [
            (
                _ST,
                "    /// the same of a PQZ pool's entry\n    #[serde(default, skip_serializing_if = \"Option::is_none\")]\n",
                "    /// the same of a PQZ pool's entry\n    #[serde(skip)]\n",
            )
        ],
        _row_test("a_stored_pqz_pool_row_is_kept_by_every_build"),
        "a_stored_pqz_pool_row_is_kept_by_every_build",
    ),
]
