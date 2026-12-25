# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The role-holder level (CTR-GOV-0038): in `entries.json`, `setRoleHolderLevel` and `roleHolderLevel` of `IGovernance` on every
kind: the setter in the module `grantRole` runs in (`GovernanceBaseCore`, over `RoleHolderLevelLib`), the view forwarded by the
face to that library (`lib`), as `grantOf` and, to `GovernanceLib`, `pendingGrant`. Idempotent.
usage (from smartcontracts/evm): python3 script/modules/add_holder_level.py; then gen_faces.py."""

import json
import subprocess

# name, parameters, returns ("" for the setter), the row it follows and copies its place from
ROWS = [
    ("setRoleHolderLevel", "uint8 level,bytes32 chainUid_", "", "setGrant"),
    ("roleHolderLevel", "", "uint8 level, uint8 pendingLevel, uint64 eta", "grantDelay"),
]
VIEWS = {"pendingGrant": "GovernanceLib", "grantOf": "RoleHolderLevelLib"}
PATH = "script/modules/entries.json"
E = json.load(open(PATH))
names = {r[0] for r in ROWS}
for k, es in E["kinds"].items():
    es[:] = [e for e in es if e["name"] not in names]
    for name, params, returns, after in ROWS:
        ps = params.split(",") if params else []
        sig = f"{name}({','.join(p.split(' ')[0] for p in ps)})"
        sel = subprocess.run(["cast", "sig", sig], capture_output=True, text=True, check=True).stdout.strip()[2:]
        i = next(i for i, e in enumerate(es) if e["name"] == after)
        row = {"sel": sel, "sig": sig, "name": name, "params": ps, "names": [p.split(" ")[-1] for p in ps]}
        lib = {} if returns == "" else {"lib": "RoleHolderLevelLib"}
        es.insert(i + 1, {**es[i], **row, "returns": returns, **lib})
    # two views of the grants leave module A for the libraries that hold their bodies: they pay for the setter
    for e in es:
        if e["name"] in VIEWS:
            e["lib"] = VIEWS[e["name"]]
with open(PATH, "w") as f:
    f.write(json.dumps(E, indent=1) + "\n")
print("entries.json:", len(ROWS), "rows on", len(E["kinds"]), "kinds")
