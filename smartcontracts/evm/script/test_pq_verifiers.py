#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Offline checks of pq_verifiers.py (no chain):
  python3 -I script/test_pq_verifiers.py      (from smartcontracts/evm)
The differential probe's and the Draft probe's cases left with their code (fndsa-precompile FP-16): they are in
legacy/fndsa-precompile/script/test_pq_verifiers.py."""

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import pq_verifiers as P  # noqa: E402


def candidates_own_only():
    """CTR-UA-0069, FP-16: each ML-DSA level's candidate is the chain's own address, never a Draft one."""
    for i, own in enumerate((0x5CAA0012, 0x5CAA0013, 0x5CAA0014)):
        c = P.candidates(i)
        assert len(c) == 1 and int(c[0], 16) == own, c


def no_verify_only_or_draft_code():
    """FP-16: the verify-only build, its differential probe and the Draft probe are not in the build."""
    for name in ("verify_only", "differential", "draft_allowed", "chain_draft", "edge_rows", "vo_args"):
        assert not hasattr(P, name), name


for t in (candidates_own_only, no_verify_only_or_draft_code):
    t()
    print("ok", t.__name__)
print("test_pq_verifiers: ok")
