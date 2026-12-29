# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 3: a signer's stores in the chain profile, its endpoints first (PQP-0143 points 2 and 3)."""

SDK = "clients/scaas-sdk"
POOL = f"{SDK}/src/confidential/pqz_pool"


def sdk(test, target="--lib"):
    """One test of the SDK, its own or of the file `target`, in a lean set of features."""
    return (
        "CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_DEV_CODEGEN_UNITS=256 scripts/capped cargo test --locked -j1"
        f" --manifest-path {SDK}/Cargo.toml --no-default-features"
        " --features vault,account,wallet,pqz,pqz-set-n2304-kmax4096,admin,vectors,file-store"
        f" {target} -- {test}"
    )


TASKS["3"] = [
    (
        "store-written-while-an-endpoint-answers",
        [(f"{POOL}/verifier.rs", "if taken || a.state != State::Due {", "if a.state != State::Due {")],
        sdk("no_store_is_touched_while_an_endpoint_has_the_request"),
        "no_store_is_touched_while_an_endpoint_has_the_request",
    ),
    (
        "store-read-without-a-put",
        [(f"{POOL}/verifier.rs", "if !a.puts.contains_key(name) {", "if false && !a.puts.contains_key(name) {")],
        sdk("no_store_is_touched_while_an_endpoint_has_the_request"),
        "no_store_is_touched_while_an_endpoint_has_the_request",
    ),
    (
        "taken-never-passed-over",
        [
            (
                f"{POOL}/verifier.rs",
                "let waits = |t: u64| head < t.saturating_add(PATIENCE);",
                "let waits = |t: u64| head < u64::MAX && t <= head;",
            )
        ],
        sdk("a_taken_request_with_no_result_is_passed_over_after_a_minute"),
        "a_taken_request_with_no_result_is_passed_over_after_a_minute",
    ),
    (
        "put-recorded-after-the-put",
        [
            (
                f"{SDK}/src/op/submit.rs",
                "    let mut v = a.round(sdk).await;\n",
                "    let mut v = a.round(sdk).await;\n"
                "    if matches!(v, Ok(None)) && a.due() {\n        v = a.put(sdk).await;\n    }\n",
            )
        ],
        sdk("at_request_row_written_committed_before_the_request_leaves"),
        "at_request_row_written_committed_before_the_request_leaves",
    ),
    (
        "renewal-from-the-first-endpoint",
        [(f"{POOL}/ask.rs", "l.goes_on_behind(std::mem::take(&mut self.behind));", "let _ = (&mut l, std::mem::take(&mut self.behind));")],
        sdk("a_renewal_goes_on_behind_the_endpoints_that_failed"),
        "a_renewal_goes_on_behind_the_endpoints_that_failed",
    ),
    (
        "credential-by-value",
        [(f"{POOL}/ask.rs", "place.is_absolute() || carries {", "place.is_absolute() || (carries && false) {")],
        sdk("a_signers_stores_refused_at_open", "--test config"),
        "a_signers_stores_refused_at_open",
    ),
]
