#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""mldsaalt.sh's mode (round 3zh MD-8; fndsa-precompile FP-11: the opposite-mode run flips both flags): the throwaway
registry's MLDSA_PRECOMPILE and FNDSA_PRECOMPILE, each the opposite of the main deploy's (its deploy JSON's
`mldsa_precompile` / `fndsa_precompile`; a book without one: `on`); under DEPLOY_SET=mldsa-off both `off` (the set
mldsa-on is the precompile side itself, by real transactions).
  python3 -I script/onchain/mldsaalt.py <deploy json> [<deploy set>]   prints `MLDSA_PRECOMPILE=<v> FNDSA_PRECOMPILE=<v>`
UNAUDITED tooling."""

import json
import sys

FLAGS = (("MLDSA_PRECOMPILE", "mldsa_precompile"), ("FNDSA_PRECOMPILE", "fndsa_precompile"))


def alt_flags(dep, deploy_set=""):
    if deploy_set == "mldsa-off":
        return {env: "off" for env, _ in FLAGS}
    return {env: "off" if dep.get(field, "on") == "on" else "on" for env, field in FLAGS}


if __name__ == "__main__":
    f = alt_flags(json.load(open(sys.argv[1])), *sys.argv[2:3])
    print(" ".join(f"{k}={v}" for k, v in f.items()))
