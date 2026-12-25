# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 6's mutants (plan 2026-12-05-pqz-anonymity-l2): the pool's creation (PQP-0001, PQP-0002): the mode, the CUSTOM
field checks, eligibility, the op 15 probe; the existing suites' op 15 mock (controller call 11); module O (controller
call 9). Loaded by runs/2026-12-05-pqz-pool-l2-mutants.py with its helpers in scope. UNAUDITED tooling."""

INIT = "smartcontracts/evm/src/pqz/pool/PqzPoolInitLib.sol"
MOCK = "smartcontracts/evm/test/pqz/helpers/PqzMock.sol"
ENTRIES = "smartcontracts/evm/script/modules/entries.json"
# kind 4's last pool row to the start of kind 5's list: rows of the libraries follow it (CTR-GOV-0037), the same in each kind
_ROWS = (L.ROOT / ENTRIES).read_text()
_NEXT = _ROWS.index('"WrappedPqzToken": [')
_LAST_O = _ROWS[_ROWS.rindex('"group": "O"', 0, _NEXT) : _NEXT + 20]
NMOD = "smartcontracts/evm/src/pqz/NormalPqzTokenModules.sol"
C = "test/pqz/pool/PqzPoolCreate.t.sol"
X = "test/pqz/pool/PqzPoolExistingSuites.t.sol"
DEF = "on = p.mode == DEFAULT && !regulated && !offchain && PqzSet.HAS_POOL && _probe();"
STARVED = "if (!ok || n != 32) revert IOpenFactory.ProbeGasLow(gasleft());"
ASP = "if (p.associationMode == NAMED_ASP ? !IUARegistry(registry).isRegistered(p.aspUA) : p.aspUA != 0) {"
DEN = "if (d[i] == 0 || d[i] > c.maxShielded || (i != 0 && d[i] <= d[i - 1])) {"
NOSET = "n2816-kmax65536"


def create(name, edits, test, path=C):
    return (name, edits, forge(path, test, "pqz/pool"), test)


def at_set(name, edits, test, s=NOSET, path=C):
    """At another set's lane (the work tree's mutated sources copied in; at-set.sh installs that set's PqzSet.sol)."""
    return (
        name,
        edits,
        f"smartcontracts/evm/script/pqz/at-set.sh {s} test --match-path {path} --match-test {test}",
        test,
    )


def field(name, old, new, test):
    return create(f"init-custom-{name}-unchecked", [(INIT, old, new)], test)


MUTANTS = [
    # the spec's three first
    at_set(
        "init-set-condition-dropped",
        [(INIT, DEF, DEF.replace("PqzSet.HAS_POOL && ", ""))],
        "test_default_noPoolSet_poolOff",
    ),
    create(
        "init-offchain-condition-dropped",
        [(INIT, DEF, DEF.replace("!offchain && ", ""))],
        "test_default_offchain_makesNoOp15Call",
    ),
    create(
        "init-op15-not-compared",
        [(INIT, "return w == PqzSet.POOL_SELFTEST;", "return n == 32;")],
        "test_default_op15OtherWord_poolOff",
    ),
    create(
        "init-failed-probe-read-as-off",
        [(INIT, STARVED, "if (!ok || n != 32) return false;")],
        "test_probeGasSweep_default",
    ),
    create(
        "init-custom-starved-read-as-unsupported",
        [(INIT, STARVED, "if (!ok || n != 32) return false;")],
        "test_probeGasSweep_custom",
    ),
    create(
        "init-regulated-default-on",
        [(INIT, DEF, DEF.replace("!regulated && ", ""))],
        "test_default_regulated_poolOff_noOp15Call",
    ),
    # one per CUSTOM refusal
    field(
        "hashMatrix", "if (p.hashMatrix > 1) revert", "if (p.hashMatrix > 2) revert", "test_custom_hashMatrix2_field2"
    ),
    field("hashKind", "if (p.hashKind != 0) revert", "if (p.hashKind > 1) revert", "test_custom_hashKind1_field3"),
    field(
        "ragequit", "if (p.ragequitMode > 1) revert", "if (p.ragequitMode > 2) revert", "test_custom_ragequit2_field4"
    ),
    field(
        "association",
        "if (p.associationMode > 2 || (p.associationMode",
        "if (p.associationMode > 3 || (p.associationMode",
        "test_custom_association3_field5",
    ),
    field(
        "chainDerived-kind",
        "(p.associationMode == CHAIN_DERIVED && !reg)",
        "(p.associationMode == CHAIN_DERIVED && reg && !reg)",
        "test_custom_chainDerived_onKind4or5_field5",
    ),
    field(
        "chainDerived-lineage",
        "if (p.associationMode == CHAIN_DERIVED && p.ragequitMode == 0) revert",
        "if (p.associationMode == CHAIN_DERIVED && p.ragequitMode == 2) revert",
        "test_custom_chainDerivedLineage_regulated_field4",
    ),
    field(
        "asp-without-named", ASP, ASP.replace(": p.aspUA != 0)", ": false)"), "test_custom_aspWithoutNamedAsp_field6"
    ),
    # asp-zero: no separate zero check (the zero id is never a holder; that mutant survived as equivalent, 0f68ffadd)
    field(
        "asp-not-holder",
        ASP,
        ASP.replace("!IUARegistry(registry).isRegistered(p.aspUA)", "p.aspUA == 0"),
        "test_custom_namedAspNotHolder_field6",
    ),
    field(
        "auditorLink",
        "if (p.auditorLink && c.auditorMode",
        "if (false && c.auditorMode",
        "test_custom_auditorLinkWithoutAuditor_field7",
    ),
    field(
        "denominations-length",
        "if (d.length > MAX_DENOMINATIONS) revert",
        "if (d.length > MAX_DENOMINATIONS + 1) revert",
        "test_custom_denominationsTooMany_field8",
    ),
    field("denominations-zero", DEN, DEN.replace("d[i] == 0 || ", ""), "test_custom_denominationZero_field8"),
    field(
        "denominations-max",
        DEN,
        DEN.replace(" || d[i] > c.maxShielded", ""),
        "test_custom_denominationAboveMaxShielded_field8",
    ),
    field(
        "denominations-order",
        DEN,
        DEN.replace("d[i] <= d[i - 1]", "d[i] < d[i - 1]"),
        "test_custom_denominationsNotIncreasing_field8",
    ),
    field(
        "maxFee",
        "if (reg && p.maxFee == 0) revert",
        "if (reg && p.maxFee == 1) revert",
        "test_custom_maxFeeZero_regulated_field9",
    ),
    # the fixtures, the probe's input, module O
    create(
        "mock-selftest-skips-op15",
        [(MOCK, "        if (!noOp15Mock) _mockPoolSelftest(bytes32(0));\n", "")],
        "test_pqzFixtureToken_isPoolOff",
        X,
    ),
    create(
        "init-probes-op13",
        [(INIT, "mstore(m, shl(248, 15))", "mstore(m, shl(248, 13))")],
        "test_default_eligible_poolOn",
    ),
    (
        "grp-pool-row-in-q",
        [
            (
                ENTRIES,
                _LAST_O,
                _LAST_O.replace('"group": "O"', '"group": "Q"', 1),
            )
        ],
        "smartcontracts/evm/script/pqz/at-set.sh mutants sh -c 'python3 script/modules/gen_faces.py >/dev/null && "
        'env FOUNDRY_TEST=test/modules FOUNDRY_OUT=out/t-modules FOUNDRY_CACHE_PATH=cache/t-modules "$CAPPED" forge test '
        "--match-path test/modules/Groups.t.sol --match-test test_g_poolEntriesRunInO'",
        "test_g_poolEntriesRunInO",
    ),
    (
        "o-entry-not-delegated-only",
        [
            (
                NMOD,
                "function poolOn() external view onlyDelegated returns (bool _p0) {",
                "function poolOn() external view returns (bool _p0) {",
            )
        ],
        forge("test/modules/Modules.t.sol", "test_m_directCallRefused", "modules"),
        "test_m_directCallRefused",
    ),
]
