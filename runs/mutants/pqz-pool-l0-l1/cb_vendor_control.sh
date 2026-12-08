#!/bin/sh
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# The Merkle hash plan's Task 7d negative control (fndsa-precompile FP-15; its evidence run and POOL_TASK=merkle-7d
# cb-vendor-unchecked): the library's build context as ffi-hashes.sh makes it (HEAD's archive, then scripts/vendor.sh
# install core and check core into it), then one byte of an installed falcon-rs file changed in the context, then the
# work tree's Dockerfile (and its Dockerfile.dockerignore), target ffi, on that context. The control holds (exit 0) when
# the build stops at the rust stage's `scripts/vendor.sh check core` naming the changed package's MISMATCH, before any
# cargo command; exit 1 when the build reaches cargo or ends any other way; 2 when the context could not be made.
# Docker bypasses scripts/capped: BuildKit capped at 3 GiB as in ffi-hashes.sh, the cargo build at 2 jobs (the Dockerfile).
#   runs/mutants/pqz-pool-l0-l1/cb_vendor_control.sh [set]     set default n2304-kmax4096
set -u
root=$(git -C "$(dirname "$0")" rev-parse --show-toplevel) || exit 2
S=${1:-n2304-kmax4096}
T=$(mktemp -d) || exit 2
trap 'rm -rf "$T"' EXIT
POOL_ST=$(git -C "$root" ls-tree -r --name-only HEAD -- smartcontracts/vectors/pqz-pool |
    grep -E '/(selftest\.json|proofs/RAGEQUIT-PUB-A0C0L0U0-[a-z0-9]+\.bin\.json)$' || true)
# shellcheck disable=SC2086 # one path per word: the repository paths hold no space
git -C "$root" archive HEAD LICENSE pqz-core smartcontracts/vectors/pqz $POOL_ST \
    $(git -C "$root" ls-tree -r --name-only HEAD -- scripts/vendor.sh vendor smartcontracts/vectors/fndsa/verify.json) |
    tar -x -C "$T/" || exit 2
{ sh "$T/scripts/vendor.sh" install core && sh "$T/scripts/vendor.sh" check core; } >"$T/vendor.log" 2>&1 || {
    tail -n 20 "$T/vendor.log"
    echo "control: the context's vendor core group fails before the change"
    exit 2
}
# one byte: the first `/` of falcon-rs 0.3.1's src/codec.rs becomes `*`
F=$T/vendor/falcon-rs-0.3.1/src/codec.rs
python3 -I -c "import sys; p = sys.argv[1]; b = bytearray(open(p, 'rb').read()); i = b.index(b'/'); b[i] = 0x2A; open(p, 'wb').write(bytes(b))" "$F" || exit 2
echo "control: one byte of vendor/falcon-rs-0.3.1/src/codec.rs changed in the context ($S)"
DOCKER_BUILDKIT=1 docker build -f "$root/pqz-core/nethermind/Dockerfile" --progress plain --resource memory=3g \
    --build-arg PQZ_SET="$S" --target ffi "$T" >"$T/build.log" 2>&1
rc=$?
grep -E 'vendor: falcon-rs-0.3.1 (OK|MISMATCH)' "$T/build.log" | sed 's/^#[0-9]* [0-9.]* //'
if grep -qE '(Compiling|Downloaded|Updating crates.io) ' "$T/build.log"; then
    echo "control FAILED: the changed tree reached cargo (docker rc=$rc)"
    exit 1
fi
if [ $rc != 0 ] && grep -q 'vendor: falcon-rs-0.3.1 MISMATCH' "$T/build.log"; then
    echo "control ok: the build stopped at scripts/vendor.sh check core, before cargo (docker rc=$rc)"
    exit 0
fi
tail -n 20 "$T/build.log"
echo "control FAILED: docker rc=$rc without the check's MISMATCH"
exit 1
