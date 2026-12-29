# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task T19b's mutants (owner 2026-12-16, PQP-0038): the ASP's key moves from creation to the post. Loaded by
runs/2026-12-05-pqz-pool-l2-mutants.py with its helpers in scope. UNAUDITED tooling.

`asp-creation-holder-restored` puts the old creation check back (a usable PQZ key of the token's class, which an own-key
`OFFCHAIN` token's scope cannot hold before the token exists); `asp-post-scope-check-dropped` drops the holder check of
the shared `_poolAuth`, so the post relies on the registry's signature check alone."""

INIT = "smartcontracts/evm/src/pqz/pool/PqzPoolInitLib.sol"
EXIT = "smartcontracts/evm/src/pqz/pool/PqzPoolExitLib.sol"
T = "test/pqz/pool/PqzPoolAsp.t.sol"

REG = "!IUARegistry(registry).isRegistered(p.aspUA)"
PROBE = "    function _probe() private view returns (bool) {\n"
HOLDER = (
    "    function _holderM(address registry, bytes32 ua) private view returns (bool) {\n"
    "        (, address ptr, bool proven) = PqzCore._keyOf(registry, ua);\n"
    "        return PqzCore._usable(proven, ptr);\n"
    "    }\n\n"
)
SCOPE = "        if (!PqzCore._usable(proven, ptr)) revert IUARegistry.UAPqzHolder(ua);\n"


def m(name, edits, test, path=T):
    """A forge mutant: its edits, the one test that kills it, in the pool directory's compile set."""
    if isinstance(edits[0], str):
        edits = [tuple(edits)]
    return (name, edits, forge(path, test, "pqz/pool"), test)


MUTANTS = [
    m(
        "asp-creation-holder-restored",
        [(INIT, REG, "!_holderM(registry, p.aspUA)"), (INIT, PROBE, HOLDER + PROBE)],
        "test_ownKeyToken_namedAsp_created",
    ),
    m("asp-post-scope-check-dropped", (EXIT, SCOPE, ""), "test_post_aspWithoutScopedKey_refused"),
]
