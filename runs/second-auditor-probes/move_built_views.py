# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""THROW-AWAY, after add_second_auditor_probe.py views-in-lib: the BUILT statement views and disclosure checks of modules Q, R, O and Z
forwarded by the face straight to a library too (size only: the placeholder stands for the library); on kinds 12 and 13 module R's other
readers as well. Then gen_faces.py."""

import json

P = "script/modules/entries.json"
E = json.load(open(P))
for k, rows in E["kinds"].items():
    if "Zether" not in k and "Pqz" not in k:
        continue
    lib = "PqzSecondAuditorProbeLib" if "Pqz" in k else "ZetherSecondAuditorProbeLib"
    moved = []
    for e in rows:
        if e.get("lib") or e["kept"] or e["mut"] == "nonpayable" or e["group"] not in "QROZ":
            continue
        n = e["name"]
        more = (
            "PqzRegulatedToken" in k
            and e["group"] == "R"
            and (n.startswith("conf") or n in ("taxedBlob", "taxedEntry"))
        )
        if n.endswith("Statement") or n == "verifyTransferAmount" or more:
            e["lib"] = lib
            moved.append(f"{e['group']}:{n}")
    print(k, " ".join(sorted(moved)))
json.dump(E, open(P, "w"), indent=1)
