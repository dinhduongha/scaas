# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The fixes of VS-0081's review of 2027-01-02: the older route's hold (H1), the final block's setting (H2), another request id (H3),
what uses a try (H4), the reason's alphabet (H7)."""

_OLD = "the_older_route_holds_the_proof_too"
_FINAL = "the_final_block_is_by_the_setting"
_BLOCK = "a_proof_unknown_here_is_checked_at_the_block_named"
_RPC = "a_result_that_is_not_canonical_is_not_read"


def _g(name, path, old, new, test):
    return (name, [(f"{SVC}/src/{path}", old, new)], svc("lean_hash_tokens", test), test)


TASKS["29"] = [
    _g(
        "the-older-route-holds-nothing",
        "lib.rs",
        "match hash && !at.reads_only {",
        "match hash && at.reads_only {",
        _OLD,
    ),
    _g(
        "the-older-route-signs-over-a-failed-store",
        "lib.rs",
        "Some(self.hold(&call, until).await?)",
        "Some(self.hold(&call, until).await.unwrap_or(lean::Held::FULL))",
        _OLD,
    ),
    _g(
        "the-older-route-holds-it-less-long",
        "lib.rs",
        "Some(self.hold(&call, until).await?)",
        "Some(self.hold(&call, until - 1).await?)",
        _OLD,
    ),
    _g(
        "the-older-route-says-it-of-every-token",
        "lib.rs",
        "            false => None,\n        };\n        let hashes",
        "            false => Some(lean::Held::OFF),\n        };\n        let hashes",
        _OLD,
    ),
    _g("block-0-is-final", "lib.rs", 'Ok(0) => "block 0".into(),', "Ok(0) => return Ok(0),", _FINAL),
    _g(
        "the-depth-stands-in-for-the-tag",
        "lib.rs",
        "Err(ChainError::Rpc(e)) => e,",
        "Err(ChainError::Rpc(_)) => return Ok(chain.head(node).await?.saturating_sub(1)),",
        _FINAL,
    ),
    _g("the-fault-names-no-setting", "lib.rs", "no block by the setting finality (", "no final block (", _FINAL),
    _g("a-tag-with-a-depth", "lib.rs", "    Tag {},\n", "    Tag,\n", _FINAL),
    _g("any-depth-is-one", "lib.rs", "saturating_sub(depth.get())", "saturating_sub(1)", _FINAL),
    _g(
        "a-majority-by-a-depth-of-its-own",
        "held.rs",
        "BlockChoice::Depth(depth.get())",
        "BlockChoice::Depth(depth.get().min(1))",
        _FINAL,
    ),
    _g(
        "another-id-is-refused-at-any-block",
        "held.rs",
        "let Some(block) = block else {",
        "let Some(block) = block.filter(|_| id.is_empty()) else {",
        "the_same_arguments_under_another_id_are_taken_at_a_block",
    ),
    _g(
        "another-statement-uses-a-try",
        "held.rs",
        "let of = Rebuilt(self, r);",
        "let _ = self.kept.try_one(id, now).await.map_err(store_fault)?;\n        let of = Rebuilt(self, r);",
        _BLOCK,
    ),
    _g(
        "a-proof-that-verifies-uses-a-try",
        "held.rs",
        'if !end.as_ref().is_err_and(|e| e.error == "VERDICT_ZERO") {',
        'if end.as_ref().is_err_and(|e| e.error != "VERDICT_ZERO") {',
        _BLOCK,
    ),
    (
        "a-reason-of-any-characters",
        [("clients/scaas-rpc/src/verify.rs", "(false, 1..=64) if reason.bytes().all(name) =>", "(false, 1..=64) =>")],
        cargo("clients/scaas-rpc", f"--all-features --test pqz_verify {_RPC}"),
        _RPC,
    ),
    (
        "a-reason-of-any-length",
        [("clients/scaas-rpc/src/verify.rs", "(false, 1..=64) if", "(false, 1..) if")],
        cargo("clients/scaas-rpc", f"--all-features --test pqz_verify {_RPC}"),
        _RPC,
    ),
]
