# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 35: the surface against PQP-0116, both ways, its gate and its last column.
_S35 = "clients/scaas-sdk/tests/pqz_pool_surface.rs"
_P35 = "clients/scaas-sdk/src/confidential/pqz_pool/scan.rs"
_C35 = "clients/scaas-sdk/src/confidential/mod.rs"
_ON = '#[cfg(feature = "pqz")]\npub(crate) mod pqz_pool;\n'


def _m35(name, file, old, new, says, test="surface_is_exactly_pqp_0116", of="pqz_pool_surface"):
    return (name, [(file, old, new)], sdk_test(f"--offline --test {of} {test}"), says)


TASKS["35"] = [
    _m35("one-call-taken-off-the-build", _P35, "    pub async fn pqz_anon_scan(", "    pub(crate) async fn pqz_anon_scan(", "pqz_anon_scan"),
    _m35("a-call-of-no-row", _P35, "    pub async fn pqz_anon_scan(", "    pub fn pqz_anon_extra(&self) {}\n    pub async fn pqz_anon_scan(", "pqz_anon_extra"),
    _m35(
        "a-refusal-of-no-negative",
        _S35,
        '"NoFreeRelayer",\n        "the_next_attempt_goes_to_the_next_free_relayer",',
        '"NoFreeRelayer",\n        "a_record_says_what_it_owes",',
        "does not name NoFreeRelayer",
        "every_refusal_of_pqp_0116_has_a_negative_and_a_control",
    ),
    _m35(
        "pool-calls-without-the-feature",
        _C35,
        _ON,
        "pub(crate) mod pqz_pool;\n",
        "pool calls without pqz",
        "pool_absent_without_pqz",
        "feature_tree",
    ),
]
