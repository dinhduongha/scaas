# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 19's auditor read of a sink credit, OC-1 / C-02 (a fault is no verdict), and Task 16's A-4 rows: the new checks alone, each
# killed by its named test with that test's own failure text (feature vectors).
_H19B = f"{UA}/src/pqz3k/handle.rs"

TASKS["19b"] = [
    (
        "sink-read-of-any-recipient",
        [(_H19B, "        if blob.to_ua != sink {\n", "        if false {\n")],
        _t19("sink::ordinary_credit_with_zeroed_recipient_opening_unreadable"),
        "the sink's key, another recipient",
    ),
    (
        "sink-read-at-another-key-version",
        [(_H19B, "        if !self.token_ok(token) || version != self.version {\n", "        if !self.token_ok(token) {\n")],
        _t19("sink::genuine_sink_credit_read"),
        "the key at another version",
    ),
    (
        "sink-fault-is-unreadable",
        [(_H19B, "            op::check_auditor_sink(ok, &c).map_err(|_| Refused::Input(NOT_CHECKED))\n", "            Ok(op::check_auditor_sink(ok, &c).unwrap_or(None))\n")],
        _t19("a_fault_is_not_an_argument", "pqz_fault"),
        "failed: sink: block",
    ),
    (
        "link-fault-is-an-argument",
        [(f"{UA}/src/facade/pqz/leg.rs", "value(pqzl::try_dec_win(&sk.0.s, ct, 0))", "value(pqzl::try_dec_win(&sk.0.s, ct, 0)).map_err(|_| Error::Argument)")],
        _t19("a_fault_is_not_an_argument", "pqz_fault"),
        "failed: link: block",
    ),
    (
        "record-scope-byte-dropped",
        [(f"{UA}/src/facade/pqz_pool/read.rs", "        PqzPoolRecordScope::Ua => a.push(0),\n", "        PqzPoolRecordScope::Ua => {}\n")],
        _t19("record_associated_data_known_answers", "pqz_pool_scan"),
        "record 0 under row 0",
    ),
]
