# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task C7: the six router ops: the chain word in each struct, the field types of PTX-0032's table, relayable at fee 0."""

_TYPES = f"{EVM}/src/governance/GovernanceRouterBase.sol"
_ROUTER = f"{EVM}/src/governance/GovernanceRouter.sol"
_PIN = "test/governance/GovRouterTypehash.t.sol"

TASKS["C7"] = [
    (
        "chain-word-left-out",
        [
            (
                _TYPES,
                "UASetConfMinAmt(bytes32 from,address target,uint64 minAmt,bytes32 chainUid,",
                "UASetConfMinAmt(bytes32 from,address target,uint64 minAmt,",
            )
        ],
        forge(_PIN, "test_uaSetConfMinAmtTypehashIsPinned"),
        "test_uaSetConfMinAmtTypehashIsPinned",
    ),
    (
        "a-uint64-rate",
        [(_TYPES, "uint8 taxMode,uint32 rateMinPpm,", "uint8 taxMode,uint64 rateMinPpm,")],
        forge(_PIN, "test_uaSetConfTaxClassTypehashIsPinned"),
        "test_uaSetConfTaxClassTypehashIsPinned",
    ),
    (
        "a-twin-that-charges-a-fee",
        [
            (
                _ROUTER,
                "        _ua(\n            T.UA_SET_CONF_TAX_ACCOUNT,",
                "        require(e.fee != 0);\n        _ua(\n            T.UA_SET_CONF_TAX_ACCOUNT,",
            )
        ],
        forge("test/as/confidential/PqzTaxConfig.t.sol", "test_router_sixOps_relayedAtFeeZero"),
        "test_router_sixOps_relayedAtFeeZero",
    ),
]
