#!/bin/sh
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# The Merkle hash plan's Task 7b mutants of vendored code (fndsa-precompile spec FP-17; POOL_TASK=merkle-7b): falcon-rs
# is git-ignored and may be a link several work trees share, so mutant_guard.py's check against HEAD cannot see it. This
# script runs pqz-ffi's test on a private, disposable copy made at run time (mktemp -d): the two falcon-rs packages
# copied and checked against scripts/vendor.sh's tree pins before any change; the mutation below applied to the copy
# only (MUT_FILE, a path inside the copy of falcon-rs 0.3.1; MUT_OLD must occur exactly once, else exit 3 = not loaded);
# pqz-core/ffi copied beside it (its target/ and runs/ left out), the rest of pqz-core and smartcontracts/ linked, so the
# build resolves ../../vendor/falcon-rs-0.4.0 to the copy (vendor/ itself: the copies, and links to Aerie and Akita). After the run the copy
# is removed and the canonical vendor/ tree is checked against its pins (scripts/vendor.sh check core). The mutant
# runner (runs/mutants/pqz-pool-l0-l1/merkle-7b.py) edits the three MUT_ lines of this tracked file, so
# scripts/mutant_guard.py restores them; the unmutated file is the baseline. The canonical tree is never edited.
#   runs/mutants/pqz-pool-l0-l1/fndsa_vendor_mutant.sh <cargo test arguments...>
set -u
MUT_FILE=''
MUT_OLD=''
MUT_NEW=''
root=$(git -C "$(dirname "$0")" rev-parse --show-toplevel) || exit 2
cd "$root" || exit 2
T=$(mktemp -d) || exit 2
trap 'rm -rf "$T"' EXIT
treeid() { # scripts/vendor.sh's: the git tree id of every file under $1
    g=$(mktemp -d)
    git init -q --bare "$g"
    GIT_INDEX_FILE="$g/index" git -c core.autocrlf=false -c core.attributesFile=/dev/null -c core.excludesFile=/dev/null \
        --git-dir="$g" --work-tree="$1" add -A -f . &&
        GIT_INDEX_FILE="$g/index" git --git-dir="$g" write-tree --missing-ok
    rm -rf "$g"
}
mkdir -p "$T/vendor" "$T/pqz-core"
for d in falcon-rs-0.3.1 falcon-rs-0.4.0; do
    cp -rL "vendor/$d" "$T/vendor/$d" || exit 2
    pin=$(grep "^core|$d|" scripts/vendor.sh | cut -d'|' -f7)
    got=$(treeid "$T/vendor/$d")
    [ -n "$pin" ] && [ "$got" = "$pin" ] || {
        echo "fndsa-vendor-mutant: the copy of $d is not its pin ($got, pin $pin)"
        exit 2
    }
    echo "fndsa-vendor-mutant: copy of $d = pin $pin"
done
# the packages fndsa-multi's path dependencies name (Cargo.lock holds them, whatever the features): linked, never edited
for e in "$root"/vendor/aerie-* "$root"/vendor/akita-*; do ln -s "$e" "$T/vendor/"; done
if [ -n "$MUT_FILE" ]; then
    python3 -I - "$T/vendor/falcon-rs-0.3.1/$MUT_FILE" "$MUT_OLD" "$MUT_NEW" <<'EOF' || exit 3
import sys
p, old, new = sys.argv[1:]
s = open(p).read()
if s.count(old) != 1:
    sys.exit(f"fndsa-vendor-mutant: not loaded, {old!r} occurs {s.count(old)} times")
open(p, "w").write(s.replace(old, new, 1))
print(f"fndsa-vendor-mutant: mutated {p.split('/vendor/', 1)[1]}")
EOF
fi
for e in pqz-core/*; do
    [ "$e" = pqz-core/ffi ] || ln -s "$root/$e" "$T/$e"
done
ln -s "$root/smartcontracts" "$T/smartcontracts"
rsync -a --exclude=target --exclude=/runs pqz-core/ffi/ "$T/pqz-core/ffi/" || exit 2
# a git-ignored cargo target of its own, kept between runs: the registry crates build once, the copied path crates
# (falcon-rs, pqz-ffi and its path dependencies, a new path each run) every run
(cd "$T/pqz-core/ffi" && CARGO_TARGET_DIR="$root/pqz-core/ffi/target/fndsa-vendor-mutant" CARGO_INCREMENTAL=0 \
    cargo test --release --offline --locked -j2 "$@")
rc=$?
rm -rf "$T"
scripts/vendor.sh check core >/dev/null || {
    echo "fndsa-vendor-mutant: the canonical vendor/ tree fails its check"
    exit 2
}
echo "fndsa-vendor-mutant: canonical vendor/ check ok"
exit $rc
