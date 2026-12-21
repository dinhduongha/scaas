#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""mldsaalt.sh's mode (round 3zh MD-8; fndsa-precompile FP-11: the opposite-mode run flips both flags): the throwaway
registry's MLDSA_PRECOMPILE and FNDSA_PRECOMPILE, each the opposite of the main deploy's (its deploy JSON's
`mldsa_precompile` / `fndsa_precompile`, each `on` or `off`; `profile`, another value or none refused by name, pq-kind-path
KP-20); under DEPLOY_SET=mldsa-off both `off` (the set mldsa-on is the precompile side itself, by real transactions).
  python3 -I script/onchain/mldsaalt.py <deploy json> [<deploy set>]   prints `MLDSA_PRECOMPILE=<v> FNDSA_PRECOMPILE=<v>`
  python3 -I script/onchain/mldsaalt.py --main <deploy json>           prints the main deploy's two fields
UNAUDITED tooling."""

import json
import sys

FLAGS = (("MLDSA_PRECOMPILE", "mldsa_precompile"), ("FNDSA_PRECOMPILE", "fndsa_precompile"))


def main_flags(dep):
    """pq-kind-path KP-20: the main deploy's two fields, each `on` or `off`. `profile` (the deploy's paths come from its
    chain profile's pqPaths) is PQ_FLAG_WITH_PATHS: there is no opposite mode on such a chain (KP-7); a missing field or
    another value is PQ_FLAG_FIELD. No field is read as `on`."""
    out = []
    for _, field in FLAGS:
        v = dep.get(field)
        if v == "profile":
            raise SystemExit(
                f"PQ_FLAG_WITH_PATHS: the main deploy's {field} is profile: its paths come from the chain profile's pqPaths "
                "(spec 2026-12-21-pq-kind-path KP-7, KP-20); the mldsaalt group does not run on it"
            )
        if v not in ("on", "off"):
            raise SystemExit(f"PQ_FLAG_FIELD: the main deploy's {field} is {v!r}: on or off only (KP-20)")
        out.append(v)
    return out


def alt_flags(dep, deploy_set=""):
    main = main_flags(dep)
    if deploy_set == "mldsa-off":
        return {env: "off" for env, _ in FLAGS}
    return {env: "off" if v == "on" else "on" for (env, _), v in zip(FLAGS, main)}


if __name__ == "__main__":
    if sys.argv[1:2] == ["--main"]:  # mldsaalt.sh's log line: the main deploy's two fields
        print(" ".join(main_flags(json.load(open(sys.argv[2])))))
        sys.exit(0)
    f = alt_flags(json.load(open(sys.argv[1])), *sys.argv[2:3])
    print(" ".join(f"{k}={v}" for k, v in f.items()))
