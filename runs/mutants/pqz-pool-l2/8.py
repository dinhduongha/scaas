# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 8's mutants (plan 2026-12-05-pqz-anonymity-l2): PQP-0109's context word `ctx` and §6's common checks, in
order (`PoolDisabled`, `PoolTokenMismatch`, `ChainUidMismatch`, `PoolExpired`, `PoolNotCanonical`). Loaded by
runs/2026-12-05-pqz-pool-l2-mutants.py with its helpers in scope. UNAUDITED tooling."""

TYPES = "smartcontracts/evm/src/pqz/pool/PqzPoolTypes.sol"
LAYER = "smartcontracts/evm/src/pqz/pool/PqzPoolLayer.sol"
T = "test/pqz/pool/PqzPoolTyped.t.sol"


def m(name, old, new, test, path):
    return (name, [(path, old, new)], forge(T, test, "pqz/pool"), test)


MUTANTS = [
    m(
        "ctx-skips-delivery",
        "abi.encode(s.openingsHash, hashDelivery(s.delivery), s.validUntilBlock)",
        "abi.encode(s.openingsHash, bytes32(0), s.validUntilBlock)",
        "test_ctx_bindsEveryField",
        TYPES,
    ),
    m(
        "ctx-skips-validUntil",
        "abi.encode(NOTE_IN_TYPEHASH, s.chainUid, s.token, s.depositNo, hashDigest(s.leaf), s.validUntilBlock)",
        "abi.encode(NOTE_IN_TYPEHASH, s.chainUid, s.token, s.depositNo, hashDigest(s.leaf), uint64(0))",
        "test_ctx_bindsEveryField",
        TYPES,
    ),
    m(
        "common-chainuid-unchecked",
        "if (chainUid != u) revert IAdmin.ChainUidMismatch(u, chainUid);",
        "",
        "test_commonChecks_order",
        LAYER,
    ),
    m(
        "common-token-unchecked",
        "if (token != address(this)) revert IPqzPool.PoolTokenMismatch();",
        "",
        "test_commonChecks_order",
        LAYER,
    ),
    m(
        "common-expiry-unchecked",
        "if (block.number > validUntilBlock) revert IPqzPool.PoolExpired();",
        "",
        "test_commonChecks_order",
        LAYER,
    ),
    m(
        "common-canonical-skips-w1",
        "if (uint64(d.w0 >> s) >= q || uint64(d.w1 >> s) >= q) revert PoolNotCanonical();",
        "if (uint64(d.w0 >> s) >= q) revert PoolNotCanonical();",
        "test_digestFields_canonical",
        TYPES,
    ),
    # beyond the plan's list: the first check and the boundary of the expiry
    m(
        "common-off-unchecked",
        "if (!PqzPoolStore.layout().on) revert IPqzPool.PoolDisabled();",
        "",
        "test_commonChecks_order",
        LAYER,
    ),
    m(
        "common-expiry-off-by-one",
        "if (block.number > validUntilBlock) revert IPqzPool.PoolExpired();",
        "if (block.number >= validUntilBlock) revert IPqzPool.PoolExpired();",
        "test_commonChecks_order",
        LAYER,
    ),
]
