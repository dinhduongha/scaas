# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 24c's mutants (CTR-PQZ-0028's Change of 2026-12-16: the OFFCHAIN verifier kinds widened, the verifier's gas bound,
rulings R1-R5, controller calls T24c-1 and T24c-2), one per refusal and per term of the bound, each with the one test of
test/pqz/pool/PqzVerifierKinds.t.sol that kills it. Loaded by runs/2026-12-05-pqz-pool-l2-mutants.py with its helpers in
scope. UNAUDITED tooling.

The bound: `W + W/63 + 5,000 + REST + 16 A <= cap` (21 A since the re-review R2-1) and `REST_FLOOR + 64 A <= cap` on the strict path (init, a proposal,
a confirm). R2's two wrong readings of an `msig`'s W are here: every member (`verifier-bound-msig-all-members`) and the
cheapest authorizing set (`verifier-bound-msig-cheapest-set`); T24c-2's two figures swapped into the other line are
`verifier-bound-floor-in-line1` and `verifier-bound-standard-in-line2`."""

CORE = "smartcontracts/evm/src/pqz/PqzCore.sol"
LIB = "smartcontracts/evm/src/pqz/PqzStateLib.sol"
T = "test/pqz/pool/PqzVerifierKinds.t.sol"
LINE1 = "            w + w / 63 + SigCheck.GAS_MARGIN + PqzSet.PQZ_VERIFIER_REST_GAS + (16 + SIG_EXEC_GAS) * a > cap\n"
LINE2 = "                || PqzSet.PQZ_VERIFIER_REST_FLOOR_GAS + 64 * a > cap\n"
KINDS = (
    "        return k == UAKinds.SECP256K1 || k == UAKinds.P256 || k == UAKinds.WEBAUTHN_P256 || k == UAKinds.MLDSA44\n"
    "            || k == UAKinds.MLDSA65 || k == UAKinds.FNDSA512 || k == UAKinds.SLHDSA128S || k == UAKinds.MLDSA87\n"
    "            || k == UAKinds.FNDSA1024;\n"
)


def m(name, edits, test):
    """A forge mutant: its edits, the one test of PqzVerifierKinds.t.sol that kills it, in the pool directory."""
    if isinstance(edits[0], str):
        edits = [tuple(edits)]
    return (name, edits, forge(T, test, "pqz/pool"), test)


def line1(new):
    return (CORE, LINE1, new)


def kind_dropped(name, kind, test):
    return m(name, (CORE, KINDS, KINDS.replace(f" || k == UAKinds.{kind}", "", 1)), test)


MUTANTS = [
    m(
        "verifier-bound-skipped-init",
        (LIB, "            s.pqzVerifierShape = PqzCore.verifierStrict(registry, c.pqzVerifierUA);\n",
         "            s.pqzVerifierShape = PqzCore.verifierShape(registry, c.pqzVerifierUA, true);\n"),
        "test_verifierBound_overCap_refused_init",
    ),
    m(
        "verifier-bound-skipped-propose",
        (LIB, "        PqzCore.verifierStrict(registry, next);\n", "        PqzCore.verifierShape(registry, next, true);\n"),
        "test_verifierBound_overCap_refused_propose",
    ),
    m(
        "verifier-bound-skipped-confirm",
        (LIB, "        s.pqzVerifierShape = PqzCore.verifierStrict(registry, next);\n",
         "        s.pqzVerifierShape = PqzCore.verifierShape(registry, next, true);\n"),
        "test_verifierBound_overCap_refused_confirm",
    ),
    m("verifier-bound-rest-dropped", line1(LINE1.replace(" + PqzSet.PQZ_VERIFIER_REST_GAS", "")),
      "test_verifierBound_overCap_refused_init"),
    m("verifier-bound-off-by-one", line1(LINE1.replace("* a > cap", "* a >= cap")),
      "test_verifierBound_overCap_refused_init"),
    m("verifier-bound-floor-line-dropped", (CORE, LINE1 + LINE2, LINE1), "test_verifierBound_floorLine_refused"),
    m("verifier-bound-calldata-dropped", line1(LINE1.replace(" + (16 + SIG_EXEC_GAS) * a", "")), "test_verifierBound_overCap_refused_init"),
    m("verifier-bound-hold-dropped", line1(LINE1.replace("w + w / 63 + SigCheck.GAS_MARGIN", "w")),
      "test_verifierBound_overCap_refused_init"),
    m("verifier-bound-floor-in-line1",
      line1(LINE1.replace("PQZ_VERIFIER_REST_GAS", "PQZ_VERIFIER_REST_FLOOR_GAS")),
      "test_verifierBound_overCap_refused_init"),
    m("verifier-bound-standard-in-line2",
      (CORE, LINE2, LINE2.replace("PQZ_VERIFIER_REST_FLOOR_GAS", "PQZ_VERIFIER_REST_GAS")),
      "test_verifierBound_floorLine_refused"),
    m(
        "verifier-bound-msig-largest-only",
        (CORE, "        for (uint256 i; i < c; ++i) {\n            (w, a) = (w + caps[j - 1 - i], a + sizes[j - 1 - i]);\n",
         "        for (uint256 i; i < (c < 1 ? c : 1); ++i) {\n            (w, a) = (w + caps[j - 1 - i], a + sizes[j - 1 - i]);\n"),
        "test_verifierBound_msig_sumsDearestQuorum",
    ),
    m(
        "verifier-bound-msig-all-members",
        (CORE, "        for (uint256 acc; acc < m.threshold && c < j; ++c) {\n",
         "        for (uint256 acc; c < j; ++c) {\n"),
        "test_verifierBound_msig_sumsDearestQuorum",
    ),
    m(
        "verifier-bound-msig-cheapest-set",
        (CORE, "            (w, a) = (w + caps[j - 1 - i], a + sizes[j - 1 - i]);\n",
         "            (w, a) = (w + caps[i], a + sizes[i]);\n"),
        "test_verifierBound_msig_sumsDearestQuorum",
    ),
    m(
        "verifier-bound-msig-unaccepted-counted",
        (CORE, "        return enabled & accepted;\n", "        return enabled;\n"),  # re-review R2-1: one msigStateOf read
        "test_verifierBound_msig_sumsDearestQuorum",
    ),
    m(
        "verifier-bound-cap-literal",
        (CORE, "        uint256 cap = IUARegistry(registry).txGasCap();\n", "        uint256 cap = 1 << 24;\n"),
        "test_verifierBound_capFromRegistry",
    ),
    m(
        "verifier-bound-on-nonstrict",
        (CORE, "        if (verifierShape(registry, v, false) != s.pqzVerifierShape) return 2;\n",
         "        if (verifierStrict(registry, v) != s.pqzVerifierShape) return 2;\n"),
        "test_verifierShape_nonStrict_unchanged",
    ),
    kind_dropped("verifier-kind-fndsa512-dropped", "FNDSA512", "test_verifierKind_fndsa512_strictAccepted"),
    kind_dropped("verifier-kind-fndsa1024-dropped", "FNDSA1024", "test_verifierKind_fndsa1024_strictAccepted"),
    kind_dropped("verifier-kind-slhdsa128s-dropped", "SLHDSA128S", "test_verifierKind_slhdsa128s_strictAccepted"),
    kind_dropped("verifier-kind-mldsa87-dropped", "MLDSA87", "test_verifierKind_mldsa87_strictAccepted"),
    m("verifier-kind-list-open", (CORE, KINDS, "        return k != 0;\n"), "test_verifierKind_othersStillRefused"),
]
