#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# gen-wallets.sh            enter a passphrase (twice), then loop until you keep one: a fresh ROOT (24 words), the
#                           SECONDARY 24 words (BIP-85 of ROOT + passphrase, index 0), and the wallets of both seeds:
#                           UAs (zether, mldsa44/65/87, fndsa512/1024, slhdsa128s) and the native wallets (EVM, BTC,
#                           Cosmos, XLM, Pi Network, Solana, NEAR, Aptos, Sui, TON, Hedera, Polkadot; account 0).
# gen-wallets.sh --recover  enter the ROOT once, then loop: each passphrase (once) gives its SECONDARY and wallets;
#                           an empty passphrase quits.
# Store ROOT, remember the passphrase: SECONDARY and every wallet are rebuilt from those two. Optionally stores a
# SECONDARY's ETH key in Foundry's keystore. Needs clientkeys deps (npm ci in clients/clientkeys).
# UNAUDITED tool; run it on an offline, trusted machine.
set -euo pipefail
D=$(cd "$(dirname "$0")" && pwd)
CAST=${CAST:-$(command -v cast || echo "$HOME/.foundry/bin/cast")}
umask 077
T=$(mktemp -d)
trap 'shred -u "$T"/* 2>/dev/null || true; rm -rf "$T"' EXIT

offer_import() {
    [ -s "$T/secondary" ] || return 0
    read -r -p "Store this SECONDARY's ETH key in Foundry's keystore? Name (empty = no): " NAME
    if [ -n "$NAME" ]; then
        "$CAST" wallet import "$NAME" --mnemonic "$T/secondary" --mnemonic-index 0
        "$CAST" wallet address --account "$NAME"
    fi
    shred -u "$T/secondary"
}

if [ "${1:-}" = "--recover" ]; then
    read -rs -p "ROOT 24 words (hidden): " ROOT
    echo
    while :; do
        read -rs -p "Passphrase (empty = quit): " P1
        echo
        [ -n "$P1" ] || break
        SCAAS_PP="$P1" SCAAS_ROOT="$ROOT" SCAAS_OUT="$T/secondary" node "$D/gen-wallets.mjs" || true
        offer_import
        echo
    done
    unset ROOT P1
    exit 0
fi

read -rs -p "Passphrase: " P1
echo
read -rs -p "Passphrase again: " P2
echo
[ -n "$P1" ] && [ "$P1" = "$P2" ] || {
    echo "passphrases empty or different" >&2
    exit 1
}
SCAAS_PP="$P1" SCAAS_OUT="$T/secondary" node "$D/gen-wallets.mjs"
unset P1 P2
offer_import
