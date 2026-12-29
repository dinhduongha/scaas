#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Writes corpus/, the fuzz target's seeds, from the rows of smartcontracts/vectors/qr/. `python3 seeds.py`; `--check`: a seed that
is missing or another is an error. A crash input kept here by hand has a name of its own and is left alone."""

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
QR = os.path.join(HERE, "../../../smartcontracts/vectors/qr")
ROWS = [
    "public, a note",
    "public signed, payer and relayer",
    "public listed",
    "public free, a suggestion",
    "hidden, a suggestion",
    "anonymous signed, family 1, a suggestion",
    "anonymous, family 2, a suggestion",
    "invoice, a rate",
    "invoice signed, an amount",
]


def seeds():
    with open(os.path.join(QR, "pay_request.json"), encoding="utf-8") as f:
        rows = {r["id"]: r for r in json.load(f)["rows"]}
    for i, name in enumerate(ROWS):
        r = rows[name]
        parts = [bytes.fromhex(p[2:]) for p in r["parts"]]
        yield f"{i}-part", b"\x00" + parts[0]
        yield f"{i}-parts", b"\x01" + b"".join(parts)
        yield f"{i}-uri", b"\x02" + r["text"].split("\n")[0].encode()
        yield f"{i}-text", b"\x03" + r["text"].encode()
        if "readable" in r:
            # the target's own table
            tail = r["readable"].split("/", 1)[1]
            yield f"{i}-readable", b"\x04scaas:a/" + tail.encode()


bad = []
os.makedirs(os.path.join(HERE, "corpus"), exist_ok=True)
for name, b in seeds():
    path = os.path.join(HERE, "corpus", name)
    if sys.argv[1:] == ["--check"]:
        if not os.path.exists(path) or open(path, "rb").read() != b:
            bad.append(name)
    else:
        with open(path, "wb") as f:
            f.write(b)
if bad:
    sys.exit(f"seeds.py: another seed than the vectors': {bad}")
