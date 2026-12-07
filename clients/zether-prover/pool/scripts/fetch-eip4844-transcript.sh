#!/bin/bash
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Fetch the EIP-4844 KZG ceremony's final transcript (ZAP-0041: `ethereum/kzg-ceremony` `transcript.json`, its 2^15
# sub-transcript the pool's string) into a fresh `mktemp -d` directory and check it against the sha256 the repository
# publishes: its Git LFS pointer at commit 38185acb (2024-01-19, "Adds final transcript output to Git LFS"), `oid
# sha256:8ed1c738…c848`, 253,714,449 bytes. Prints the file's path; nothing is committed. The release's own check of
# that sha256 and ZAP-0042 (1)'s verification of the whole chain are Task 17's controller steps. The release's final
# transcript is the 2^15 sub-transcript extracted from it (review R5-1), committed as
# smartcontracts/vectors/zether-pool/srs/eip4844-2p15.json; the manual workflow pool-transcript.yml checks it:
#   T=$(clients/zether-prover/pool/scripts/fetch-eip4844-transcript.sh)
#   zether-pool-setup extract --check "$T" smartcontracts/vectors/zether-pool/srs/eip4844-2p15.json
set -euo pipefail
COMMIT=38185acb486860ac8dd23476237d97c91b809d77
SHA256=8ed1c73857e77ae98ea23e36cdcf828ccbf32b423fddc7480de658f9d116c848
SIZE=253714449
dir=$(mktemp -d)
out="$dir/transcript.json"
echo "[fetch] ethereum/kzg-ceremony@$COMMIT transcript.json ($SIZE bytes) into $dir" >&2
curl -fsSL --retry 3 -o "$out" "https://media.githubusercontent.com/media/ethereum/kzg-ceremony/$COMMIT/transcript.json"
got=$(sha256sum "$out" | cut -d' ' -f1)
if [ "$got" != "$SHA256" ] || [ "$(stat -c %s "$out")" != "$SIZE" ]; then
    echo "[fetch] FAIL sha256 $got, expected $SHA256" >&2
    rm -rf "$dir"
    exit 1
fi
echo "[fetch] ok sha256 $SHA256" >&2
echo "$out"
