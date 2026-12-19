# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 19's mutants (plan 2026-12-05-pqz-anonymity-l2): `NAMED_ASP`'s root post (PQP-0038). Loaded by
runs/2026-12-05-pqz-pool-l2-mutants.py with its helpers in scope. UNAUDITED tooling.

`asp-any-signer` drops the ASP's `auth` check (the struct names no signer: the signer is the pool's `aspUA`, so a check
of any other signer is the check left out); `asp-wrong-purpose` reads the signature under `PURPOSE_METATX` in the shared
`PqzPoolExitLib.poolAuth`."""

LAYER = "smartcontracts/evm/src/pqz/pool/PqzPoolLayer.sol"
EXIT = "smartcontracts/evm/src/pqz/pool/PqzPoolExitLib.sol"
T = "test/pqz/pool/PqzPoolAsp.t.sol"

AUTH = "        _poolAuth(e.registry, asp, digest, auth);\n"
USE = "        _useNonce(asp, a.batch);\n"
RING = "        l.aspRoots[seq % 30] = a.root;\n"
PURPOSE = "requireAuthorized(ua, PqzPoolTyped.PURPOSE_PQZ_POOL, digest, auth)"


def m(name, edits, test, path=T):
    """A forge mutant: its edits, the one test that kills it, in the pool directory's compile set."""
    if isinstance(edits[0], str):
        edits = [tuple(edits)]
    return (name, edits, forge(path, test, "pqz/pool"), test)


MUTANTS = [
    m("asp-any-signer", (LAYER, AUTH, ""), "test_otherSigner_refused"),
    m("asp-nonce-not-consumed", (LAYER, USE, ""), "test_nonceConsumed_replayRefused"),
    m("asp-ring-29", (LAYER, RING, RING.replace("% 30", "% 29")), "test_ring_keepsLast30"),
    m(
        "asp-wrong-purpose",
        (EXIT, PURPOSE, PURPOSE.replace("PqzPoolTyped.PURPOSE_PQZ_POOL", "UAKinds.PURPOSE_METATX")),
        "test_signedUnderOtherPurpose_refused",
    ),
]
