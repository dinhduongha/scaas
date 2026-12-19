# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The mutants of the re-review R2's row R2-3: script/pqz/rest-release.sh's own rules (one directory built and read, the
lane locked through both steps, exactly one passed test), killed by script/pqz/test_rest_release.py, and the real release
test run by the real runner on a pin 65 gas under its figure, which rounds to the same REST. Loaded by
runs/2026-12-05-pqz-pool-l2-mutants.py with its helpers in scope. UNAUDITED tooling."""

EVM = "smartcontracts/evm/"
RUNNER = EVM + "script/pqz/rest-release.sh"
LANES = EVM + "script/pqz/lanes.sh"
CHECK = f"python3 -I {EVM}script/pqz/test_rest_release.py"


def r(name, path, old, new, text):
    return (name, [(path, old, new)], CHECK, text)


MUTANTS = [
    r(
        "release-build-in-the-callers-directory",
        RUNNER,
        "    FOUNDRY_OUT=$REL FOUNDRY_CACHE_PATH=cache/release cap script/release.sh",
        "    cap script/release.sh",
        "a caller's FOUNDRY_OUT, over a stale artifact",
    ),
    r(
        "release-skip-passes",
        RUNNER,
        """    [ "$(grep -c "^\\[PASS\\] $TEST()" "$log")" = 1 ] &&\n""",
        "    true || \n",
        "a skipped test",
    ),
    r("release-lane-unlocked", LANES, '    exec "$@"\nfi\n[ -z "$MODULES" ]', '    exec "$@" 9>&-\nfi\n[ -z "$MODULES" ]', "unlocked"),
    r(
        "release-empty-build-passes",
        RUNNER,
        '        [ -f "$REL/$n.sol/$n.json" ] || {',
        "        true || {",
        "a build that wrote nothing",
    ),
    (
        "release-pin-below-its-figure",
        [
            (
                EVM + "test/vectors/pqz-pool-gas/n2304-kmax4096.json",
                '"pqz_pool_release_rest_standard": 9698165',
                '"pqz_pool_release_rest_standard": 9698100',
            )
        ],
        EVM + "script/pqz/rest-release.sh n2304-kmax4096",
        "pqz_pool_release_rest_standard: 9698165 != 9698100",
    ),
]
