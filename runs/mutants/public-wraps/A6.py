# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task A6's mutants (plan 2026-12-04-public-wraps: `clientkeys`, PWR-0015): A5's forms in JS, loaded by
runs/2026-12-04-public-wraps-mutants.py. Each runs clientkeys' `test/public-wraps.test.js` against
smartcontracts/vectors/factory/public_wraps.json; its expected text is the killing test's failure line. UNAUDITED tooling."""

CK = "clients/clientkeys/src/factory.js"
CMD = '"$CAPPED" node --test clients/clientkeys/test/public-wraps.test.js'


def dies(test):
    return f"✖ {test}"


ROWS = "every row: the salt and the address, both kind numbers"
CALLS = "the calldata column, byte for byte"
DEC = "the answer and returned columns into their named places; each decoder refuses the other's length"

MUTANTS = [
    ("PW-A6-1-token-kind-swapped",
     [(CK, "{ zether: { abi: 0, tokenKind: 3 }, pqz: { abi: 1, tokenKind: 5 } }",
       "{ zether: { abi: 0, tokenKind: 5 }, pqz: { abi: 1, tokenKind: 3 } }")],
     CMD, dies(ROWS)),
    ("PW-A6-2-salt-without-d",
     [(CK, '[hex(addr(underlying)), BigInt(d)])));', '[hex(addr(underlying)), 0n])));')],
     CMD, dies(ROWS)),
    ("PW-A6-3-six-places-permuted",
     [(CK, "const [z0, z2, z6, p0, p2, p6] = addressWords(ret, 6);",
       "const [p0, p2, p6, z0, z2, z6] = addressWords(ret, 6);")],
     CMD, dies(DEC)),
    ("PW-A6-4-calldata-token-kind",
     [(CK, "const { abi } = wrapKindOf(wrapKind);", "const { tokenKind: abi } = wrapKindOf(wrapKind);")],
     CMD, dies(CALLS)),
    ("PW-A6-5a-three-word-decoder-takes-192",
     [(CK, "const [d0, d2, d6] = addressWords(ret, 3);",
       "const [d0, d2, d6] = addressWords(hex(fromHex(ret).subarray(0, 96)), 3);")],
     CMD, dies(DEC)),
    ("PW-A6-5b-three-places-permuted",
     [(CK, "return { d0, d2, d6 };", "return { d0: d2, d2: d0, d6 };")],
     CMD, dies(DEC)),
]
