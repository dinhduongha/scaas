# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# PQP-0100's row for STATEMENT_MISMATCH and STATEMENT_VIEW_REVERTED: the statement read again before a new request.
_A = "clients/scaas-sdk/src/confidential/pqz_pool/ask.rs"
_F = "clients/scaas-sdk/src/confidential/pqz_pool/verifier.rs"
_V = "vault,account,wallet,zether,zether-anon,pqz,pqz-set-n2304-kmax4096,admin,user-profile,vectors,test-hooks"


def _t(name):
    return sdk_test(f"--lib op::tests::committed::{name}", _V)


_SAME = _t("a_refused_statement_still_the_chains_is_asked_once_more")
_MOVED = _t("a_moved_statement_is_asked_of_nobody_again")

TASKS["24r"] = [
    (
        "statement-comparison-dropped",
        [(_A, "Ok(b) if b == same =>", "Ok(b) if b == same || !b.is_empty() =>")],
        _MOVED,
        "StatementMoved",
    ),
    (
        "read-chain-joined-with-new-request",
        [(_A, "Action::ReadChain => kept.reread = kept.moved.is_none().then_some(*at),", "Action::ReadChain => kept.renew = true,")],
        _MOVED,
        "StatementMoved",
    ),
    (
        "statement-read-at-the-same-block",
        [(_F, "if at.number > *above =>", "if at.number >= *above =>")],
        _SAME,
        "a_refused_statement_still_the_chains_is_asked_once_more",
    ),
    (
        "moved-statement-asked-again",
        [(_A, "self.kept.reread.is_some() || self.kept.moved.is_some()", "self.kept.reread.is_some()")],
        _MOVED,
        "a new request kept",
    ),
    (
        # the guard on what is open already
        "moved-statement-posted-again",
        [(_A, "            u64::MAX\n        } else {", "            *head\n        } else {")],
        _t("an_open_request_over_a_moved_statement_is_not_posted_again"),
        "moved: true",
    ),
]
