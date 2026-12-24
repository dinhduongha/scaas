# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 9 as changed by the key-refresh plan's Task 5: which keys a scheduled read asks (PKR-0001, 0002, 0003, 0005, 0006).
_K = "clients/scaas-sdk/src/confidential/pqz_pool/keys.rs"
_LIB = "--lib pqz_pool::keys::tests::"
TASKS["9"] = [
    (
        "tail-of-the-tokens-own-generation-alone",
        [(_K, "t.iter().flatten().copied().collect()", "t.last().into_iter().flatten().copied().collect()")],
        sdk_test(_LIB + "only_what_a_tail_names_is_asked"),
        "in the older generation's list",
    ),
    (
        "long-tail-read-where-the-set-is-shorter",
        [(_K, "self.begun || n.iter()", "true || n.iter()")],
        sdk_test(_LIB + "a_long_tail_is_read_only_where_it_is_the_shorter_way"),
        "the held words stand",
    ),
    (
        "missing-recorded-at-a-lost-pin",
        [(_K, "                .await?;\n                keys.missing.insert(p);", "                .await\n                .ok();\n                keys.missing.insert(p);")],
        sdk_test(_LIB + "a_missing_part_holds_only_what_uses_it"),
        "is_err()",
    ),
    (
        "short-length-of-another-source-fails-this-one",
        [(_K, "let same = self.moved_by.as_ref() == Some(by);", "let same = self.moved_by.is_some() || by.agreed;")],
        sdk_test(_LIB + "a_length_below_its_cursor"),
        "Restart",
    ),
    (
        "zero-byte-dropped",
        [(_K, "c.extend([0x60, OUT - 1, 0xf3]);", "c.extend([0x60, OUT, 0xf3]);")],
        sdk_test(_LIB + "creation_code_runs_on_an_evm -- --ignored"),
        "creation_code_runs_on_an_evm",
    ),
]
