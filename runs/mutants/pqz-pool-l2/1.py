# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 1's mutants (plan 2026-12-05-pqz-anonymity-l2; controller call 21, owner 2026-12-13: the release profile),
loaded by runs/2026-12-05-pqz-pool-l2-mutants.py with its helpers in scope. The size gate's new rules, killed by its
own self-test, and script/release.sh's (the switch clean, the face check, the default out/ refused), killed by its own
--self-test. UNAUDITED tooling."""

GATE = "scripts/size_gate.py"
SELF = "python3 -I scripts/size_gate.py --self-test"
REL = "smartcontracts/evm/script/release.sh"
RSELF = "sh smartcontracts/evm/script/release.sh --self-test"
MUTANTS = [
    (
        "gate-keeps-via-ir-twins",
        [(GATE, 'kept = {n.removesuffix(".default"): v for n, v in sizes.items() if not n.endswith(".via-ir")}', "kept = dict(sizes)")],
        SELF,
        "profile_dupes",
    ),
    (
        "gate-passes-twinless-via-ir",
        [(GATE, 'n.endswith(".via-ir") and n.removesuffix(".via-ir") not in kept]', 'n.endswith(".via-ir") and False]')],
        SELF,
        "profile_dupes",
    ),
    (
        "gate-out-ignores-foundry-out",
        [(GATE, 'return os.path.join(root, os.environ.get("FOUNDRY_OUT") or "out")', 'return os.path.join(root, "out")')],
        SELF,
        "library_sizes",
    ),
    (
        "gate-default-twin-not-renamed",
        [(GATE, 'kept = {n.removesuffix(".default"): v', 'kept = {n: v')],
        SELF,
        "profile_dupes",
    ),
    (
        "release-never-cleans",
        [(REL, '        rm -rf "$o" "$c"\n', "")],
        RSELF,
        "a changed block did not clean",
    ),
    (
        "release-face-legacy-passes",
        [(REL, '.get("viaIR") is True else 1)', '.get("viaIR") is not None or True else 1)')],
        RSELF,
        "a legacy face passed",
    ),
    (
        "release-nested-twin-passes",
        [(REL, '        if [ -d "$o/$f.sol" ]; then', '        if false; then')],
        RSELF,
        "a nested twin passed",
    ),
    (
        "release-default-out-accepted",
        [(REL, '    case "$FOUNDRY_OUT" in out | out/ | ./out | ./out/)', '    case "$FOUNDRY_OUT" in nothing)')],
        RSELF,
        "the default out/ was accepted",
    ),
    (
        "release-stamp-whole-file",
        [(REL, "stamp() { sed -n '/^\\[profile\\.release\\]/,/^\\[/{/^\\[profile\\.release\\]/p;/^\\[/!p}' \"$1\" | sha256sum", 'stamp() { cat "$1" | sha256sum')],
        RSELF,
        "another section moved the stamp",
    ),
]
