# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The mutants of the re-review R2's rows R2-2 (the admission list: its generator without the registry call's hold, or with
one configuration twice, killed by --check on the committed list) and R2-3: script/pqz/rest-release.sh's own rules (one directory built and read, the
lane locked through both steps, exactly one passed test), killed by script/pqz/test_rest_release.py, and the real release
test run by the real runner on a pin 65 gas under its figure, which rounds to the same REST. Loaded by
runs/2026-12-05-pqz-pool-l2-mutants.py with its helpers in scope. UNAUDITED tooling."""

EVM = "smartcontracts/evm/"
RUNNER = EVM + "script/pqz/rest-release.sh"
LANES = EVM + "script/pqz/lanes.sh"
CHECK = f"python3 -I {EVM}script/pqz/test_rest_release.py"
ADM = EVM + "script/pqz/verifier_admission.py"
LIST = f"python3 -I {ADM} n2304-kmax4096 9699000 --check {EVM}runs/2026-12-20-pqz-verifier-admission.txt"
STALE = "is not the generator's output"


def r(name, path, old, new, text):
    return (name, [(path, old, new)], CHECK, text)


MUTANTS = [
    (
        "admission-without-the-hold",
        [
            (
                ADM,
                "return w + w // 63 + MARGIN + (16 + (SIGEXEC if today else 0)) * a, 64 * a",
                "return w + MARGIN + (16 + (SIGEXEC if today else 0)) * a, 64 * a",
            )
        ],
        LIST,
        STALE,
    ),
    ("admission-one-configuration", [(ADM, '("ML-DSA on its precompile", True)', '("ML-DSA on its precompile", False)')], LIST, STALE),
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
    r(
        "release-old-figure-kept",
        RUNNER,
        'pins.pop("pqz_pool_release_rest_standard", None)\n',
        "",
        "the figure: measured, none, untouched",
    ),
    (
        "release-pin-below-its-figure",
        [
            (
                EVM + "test/vectors/pqz-pool-gas/n2304-kmax4096.json",
                '"pqz_pool_release_rest_standard": 9700930',
                '"pqz_pool_release_rest_standard": 9700100',
            )
        ],
        EVM + "script/pqz/rest-release.sh n2304-kmax4096",
        "pqz_pool_release_rest_standard: 9700930 != 9700100",
    ),
]
