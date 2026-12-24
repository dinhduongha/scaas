# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 2 (PQP-0126's tiers in the key worker): each mutant killed by its named test of tests/pqz_pool_tiers.rs
# (feature vectors), run alone, with that test's own failure text.
_KEYS = f"{UA}/src/facade/pqz_pool/keys.rs"


def _t2(path):
    return ua_test(f"--features vectors --test pqz_pool_tiers -- --exact {path}")


TASKS["2"] = [
    (
        "full-handle-keeps-poolseed",
        [
            (
                _KEYS,
                "            let mut out = slot_buf(&branch(&ps, held)?);\n",
                "            let mut out = slot_buf(&branch(&ps, held)?);\n"
                "            if matches!(elements, ElemOf::Ak) {\n"
                "                out.extend(ps.iter());\n"
                "            }\n",
            )
        ],
        _t2("v::full_handle_has_no_spend_branch"),
        "full_handle_has_no_spend_branch: the slot holds poolSeed",
    ),
    (
        "incoming-handle-keeps-fvkseed",
        [
            (
                _KEYS,
                "            let mut out = slot_buf(&branch(&ps, held)?);\n",
                "            let mut out = slot_buf(&branch(&ps, held)?);\n"
                "            if matches!(elements, ElemOf::O) {\n"
                "                out.extend(branch(&ps, Branch::Fvk)?.iter());\n"
                "            }\n",
            )
        ],
        _t2("v::incoming_handle_has_no_full_branch"),
        'incoming_handle_has_no_full_branch: shared: the slot holds "fvkSeed"',
    ),
    (
        "pool-handle-ignores-lock",
        [
            (
                f"{UA}/src/facade/pqz_pool/slot.rs",
                "        let r = self.slot.secret.with(f)??;\n",
                "        let r = match self.slot.secret.with(|s| Zeroizing::new(s.to_vec())) {\n"
                "            Ok(s) => f(&s),\n"
                "            Err(_) => f(&[0; 32 + 6 * 64]),\n"
                "        }?;\n",
            )
        ],
        _t2("locked_wallet_revokes_pool_handles"),
        "locked_wallet_revokes_pool_handles: spend after lock",
    ),
]
