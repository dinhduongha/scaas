# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 6a, first part: one holder key for the three key classes at the pool's hidden deposit, and the acceptance of a token's own key
without the opening at every call that decrypts under it (PQP-0142)."""

_K = "clients/ua-rs/src/facade/pqz"
_L = "clients/ua-rs/src/facade/pqz_pool/link.rs"


def _ua(target, test):
    """One test of `ua-rs`, in its test file `target`."""
    return f"cd clients/ua-rs && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --features pqz,pqz-set-n2304-kmax4096,vectors --test {target} {test}"


def _pool(test):
    return _ua("pqz3k", f"handle::pool::{test}")


_CROSS = _pool("another_keys_token_is_refused_before_a_use")
_STEPS = _pool("every_class_makes_both_steps")
_ACCEPT = _pool("step_1_under_an_own_key_asks_the_acceptance")
_CHECKED = _pool("step_1_spends_only_what_the_holder_check_passed")

TASKS["6a"] = [
    (
        "class-not-compared",
        [
            (
                f"{_K}/holder.rs",
                "        same.then_some(()).ok_or(Error::PqzKeyMismatch)\n",
                "        let _ = same;\n        Ok(())\n",
            )
        ],
        _CROSS,
        "step 1",
    ),
    (
        "scope-without-the-chain",
        [
            (
                f"{_K}/token_key.rs",
                "        (chain_uid, token) == (&self.chain_uid, &self.token)\n",
                "        let _ = chain_uid;\n        token == &self.token\n",
            )
        ],
        _CROSS,
        "another chain's own key on own key",
    ),
    (
        "a-group-on-the-shared-scope",
        [
            (
                f"{_K}/holder.rs",
                "            if k.is_group() {\n",
                "            if k.is_group() && k.version() == u64::MAX {\n",
            )
        ],
        _pool("an_msig_on_the_shared_scope_is_refused_by_name"),
        "an_msig_on_the_shared_scope_is_refused_by_name",
    ),
    (
        "registry-derivation-for-a-scoped-key",
        [
            (
                f"{_K}/token_key.rs",
                "crate::pqz3k::pqz_token_key_seed_without_opening(\n            seed, account, index, chain_uid, token, version,\n        );",
                "crate::wallet::derive::hkdf_pq_version(seed, TAG, account, index, version, 32)?;",
            )
        ],
        _pool("the_keys_of_the_classes_differ"),
        "the_keys_of_the_classes_differ",
    ),
    (
        "acceptance-from-a-stored-flag",
        [
            (
                f"{_K}/token_key.rs",
                "            _ => Err(Error::TokenKeyExposureNotAccepted),\n",
                "            None => Ok(&self.key),\n            _ => Err(Error::TokenKeyExposureNotAccepted),\n",
            )
        ],
        _ACCEPT,
        "none",
    ),
    (
        "acceptance-of-another-token",
        [
            (
                f"{_K}/token_key.rs",
                "            Some(a) if (a.chain_uid, a.token) == (self.chain_uid, self.token) => Ok(&self.key),\n",
                "            Some(_) => Ok(&self.key),\n",
            )
        ],
        _ACCEPT,
        "another token's",
    ),
    (
        "acceptance-not-asked-at-step-1",
        [
            (
                f"{_K}/step1.rs",
                "            Self::OwnKey(k) => k.accepted(accept)?,\n",
                "            Self::OwnKey(k) => k.accepted(accept).unwrap_or(k.undecrypting()),\n",
            )
        ],
        _ACCEPT,
        "none",
    ),
    (
        "acceptance-not-asked-by-a-debit",
        [
            (
                f"{_K}/token_key.rs",
                "        self.accepted(accept)?.run(&c, &Draw::os()?)\n",
                "        self.accepted(accept).unwrap_or(&self.key).run(&c, &Draw::os()?)\n",
            )
        ],
        _ua("pqz3k", "handle::debit::a_token_key_without_the_opening"),
        "the acceptance",
    ),
    (
        "acceptance-not-asked-by-the-auditors-link",
        [
            (
                _L,
                "        let key = self.accepted(accept)?;\n        verified(14, &stmt, proof)?;\n",
                "        let _ = accept;\n        let (chain_uid, token) = (domain.chain_uid, domain.contract);\n        let key = self.accepted(Some(&AcceptTokenKeyExposure { chain_uid, token }))?;\n        verified(14, &stmt, proof)?;\n",
            )
        ],
        _ua("pqz_pool_link", "token_key_reads_its_own_link"),
        "the acceptance",
    ),
    (
        "acceptance-not-asked-by-an-audited-credit",
        [
            (
                f"{_K}/token_key.rs",
                "        Ok((c, self.accepted(accept)?))\n",
                "        Ok((c, self.accepted(accept).unwrap_or(&self.key)))\n",
            )
        ],
        _ua("pqz_pool_link", "token_key_reads_its_own_payout"),
        "the acceptance",
    ),
    (
        "acceptance-not-asked-by-a-taxed-payment",
        [
            (
                f"{_K}/token_key.rs",
                "        self.accepted(accept)?\n            .prove_tax_drawn(",
                "        self.accepted(accept).unwrap_or(&self.key)\n            .prove_tax_drawn(",
            )
        ],
        _ua("tax_build", "tax_payment_by_a_token_key"),
        "the acceptance",
    ),
    (
        "acceptance-not-asked-by-an-audited-tax",
        [
            (
                f"{_K}/audit.rs",
                "        let key = self.accepted(accept)?;\n",
                "        let key = self.accepted(accept).unwrap_or(self.undecrypting());\n",
            )
        ],
        _pool("the_reads_of_a_taxed_payment_ask_the_acceptance"),
        "audited: none",
    ),
    (
        "acceptance-not-asked-by-a-sent-tax",
        [
            (
                f"{_K}/tax_blob.rs",
                "        self.accepted(accept)?.read_sent_tax(at)\n",
                "        self.accepted(accept).unwrap_or(self.undecrypting()).read_sent_tax(at)\n",
            )
        ],
        _pool("the_reads_of_a_taxed_payment_ask_the_acceptance"),
        "sent: none",
    ),
    (
        "link-read-before-its-proof",
        [
            (
                _L,
                "        let key = self.accepted(accept)?;\n        verified(14, &stmt, proof)?;\n",
                "        let key = self.accepted(accept)?;\n",
            )
        ],
        _ua("pqz_pool_link", "token_key_reads_its_own_link"),
        # its words are in the statement, which the proof alone holds to it: the first of the cases that asks the proof
        "another linkCommit",
    ),
    (
        "step-2-reads-the-sink-credit",
        [
            (
                f"{_K}/step1.rs",
                "        self.leg_opened(&leg)\n",
                "        if let Ok(ct) = <&[u8; CT_BYTES]>::try_from(s.ct.as_slice()) {\n            let _ = self.with_sk(|_, sk| value(pqzl::try_dec_win(&sk.0.s, ct, 0)));\n        }\n        self.leg_opened(&leg)\n",
            )
        ],
        _STEPS,
        "step 2 decrypts nothing",
    ),
    (
        "sinks-opening-sealed",
        [
            (
                f"{_K}/opening.rs",
                "            Role::Recipient if to.ua == crate::pqz_pool_sink() => Ok(vec![0; OPENING]),\n",
                "",
            )
        ],
        _STEPS,
        "every_class_makes_both_steps",
    ),
    (
        "failed-credit-counted",
        [
            (
                f"{_K}/holder.rs",
                "                Some(Checked::Skip(_)) => return Err(Refused::Window.into()),\n",
                "                Some(Checked::Skip(_)) => accepted.push(None),\n",
            ),
            # the gate asks the acceptance again: a defect of one of the two alone changes nothing
            (
                "clients/ua-rs/src/pqz3k/handle.rs",
                "            if !ok {\n                return Err(Refused::Window);\n",
                "            if !ok && e.accepted.is_some() {\n                return Err(Refused::Window);\n",
            ),
        ],
        _CHECKED,
        "not marked",
    ),
]
