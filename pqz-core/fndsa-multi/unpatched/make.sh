#!/bin/bash
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# The row "a proof made by the unpatched pin" (spec CTR-PQZ-0054; plan 2026-12-13-fndsa-multi-l01 Task 8), made once:
# fetch the pristine Aerie at 49b6c21 (none of vendor/aerie-49b6c21.local's patches), add the example beside this
# script to its aerie-prover (with the upstream workspace's fn-dsa as a dev-dependency), sign kat-8's records with
# fn-dsa and prove, then write smartcontracts/vectors/fndsa-multi/unpatched.json (kat-8's message and keys and the
# proof). The generator (fndsa-multi-vectors) reads it. Needs the network for the fetch and upstream's git
# dependencies. Through scripts/capped, foreground:
#   scripts/capped pqz-core/fndsa-multi/unpatched/make.sh
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
crate=$(cd "$here/.." && pwd)
root=$(cd "$crate/../.." && pwd)
commit=49b6c212c209286c536196f53618823ffdf0e899
export CARGO_INCREMENTAL=0 RUSTUP_TOOLCHAIN=${RUSTUP_TOOLCHAIN:-1.100.1}
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT

echo "unpatched: fetch Aerie $commit"
git init -q "$t/aerie"
git -C "$t/aerie" fetch -q --depth 1 https://github.com/a16z/aerie "$commit"
git -C "$t/aerie" checkout -q FETCH_HEAD
[ "$(git -C "$t/aerie" rev-parse HEAD)" = "$commit" ] || {
    echo "unpatched: not $commit" >&2
    exit 1
}

echo "unpatched: the request (kat-8's message and test key pairs)"
(cd "$crate" && cargo run --locked --release -q --features prove --bin fndsa-multi-vectors -- --unpatched-request "$t/request.txt")

echo "unpatched: sign with fn-dsa and prove on the pristine tree"
cp "$here/fndsa_multi_unpatched.rs" "$t/aerie/crates/aerie-prover/examples/"
sed -i '/^\[dev-dependencies\]/a fn-dsa = { workspace = true }' "$t/aerie/crates/aerie-prover/Cargo.toml"
(cd "$t/aerie" && CARGO_TARGET_DIR="$crate/target/unpatched" cargo run --release -q -p aerie-prover \
    --example fndsa_multi_unpatched -- "$t/request.txt" >"$t/proof.hex")

message=$(head -1 "$t/request.txt")
keys=0x$(tail -n +2 "$t/request.txt" | cut -d' ' -f2 | sed 's/^0x//' | tr -d '\n')
out="$root/smartcontracts/vectors/fndsa-multi/unpatched.json"
mkdir -p "$(dirname "$out")"
printf '{\n"commit": "%s",\n"count": 8,\n"message": "%s",\n"keys": "%s",\n"proof": "%s"\n}\n' \
    "$commit" "$message" "$keys" "$(cat "$t/proof.hex")" >"$out"
echo "unpatched: wrote smartcontracts/vectors/fndsa-multi/unpatched.json ($(wc -c <"$out") bytes)"
