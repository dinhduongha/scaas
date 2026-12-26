# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 9 (replacement openings; ZAP-0054, ZAP-0077, ZAP-0078): each mutant breaks one property of the import or of the
# payer's resend and is killed by the assertion that names it.
_N = "clients/scaas-sdk/src/confidential/pool_notes.rs"
_C = "clients/scaas-sdk/src/confidential/pool_scan.rs"
_NT = "--lib confidential::pool_notes::tests"
TASKS["9"] = [
    (
        # an opening of another pool refused before the read a taken one makes
        "imp-refusal-skips-the-read",
        [(_N, '    let (notes, got) = read(sdk, r, on, Some(Ask::Import(&opening))).await?;', '    if fld(&opening, "token").as_str() != Some(crate::text::hex(&on.token).as_str()) {\n        return Err(SdkError::OpeningRefused);\n    }\n    let (notes, got) = read(sdk, r, on, Some(Ask::Import(&opening))).await?;')],
        sdk_test(f"{_NT}::refused_import_reads_as_an_accepted_one", POOL),
        'another token: the requests tell the refusal',
    ),
    (
        # a refused opening followed by another scan
        "imp-refusal-triggers-rescan",
        [(_N, '    let Got::Imported(at) = got else {\n        return', '    let Got::Imported(at) = got else {\n        read(sdk, r, on, None).await?;\n        return')],
        sdk_test(f"{_NT}::refused_import_reads_as_an_accepted_one", POOL),
        'the requests tell the refusal',
    ),
    (
        # a note imported below the checkpoint compared from it
        "imp-matched-from-the-checkpoint",
        [(_N, 'let floor = if at < first { 0 } else { passed };', 'let floor = passed;')],
        sdk_test(f"{_NT}::imported_opening_is_merged_and_followed", POOL),
        'import_lines full',
    ),
    (
        # an imported entry kept under the mark a reread drops
        "imp-kept-as-reopenable",
        [(_N, '                position: at,\n                mark: POOL_MARK_IMPORTED,', '                position: at,\n                mark: POOL_MARK_REOPENABLE,')],
        sdk_test(f"{_NT}::imported_opening_is_merged_and_followed", POOL),
        '  left: 0\n right: 1',
    ),
    (
        # an opening that does not rebuild the leaf not refused
        "imp-commits-a-refused-opening",
        [(_C, 'Err(e) if matches!(e.code(), "Argument" | "Aead" | "LeafMismatch")', 'Err(e) if matches!(e.code(), "Argument")')],
        sdk_test(f"{_NT}::refused_import_reads_as_an_accepted_one", POOL),
        'the sealed note changed',
    ),
    (
        # an opening already found starts its line again
        "imp-replaces-the-followed-line",
        [(_N, 'if self.lines.get(&at).is_some_and(followed) {', 'if self.lines.get(&at).is_some_and(followed) && false {')],
        sdk_test(f"{_NT}::imported_opening_is_merged_and_followed", POOL),
        'twice',
    ),
    (
        # the digest of the lines before the import
        "import-commits-without-the-digest",
        [(_N, '        lines_digest: st.digest()?,', '        lines_digest: match ask {\n            Some(Ask::Import(_)) => lines_digest([].into_iter()),\n            _ => st.digest()?,\n        },')],
        sdk_test(f"{_NT}::imported_opening_is_merged_and_followed", POOL),
        'failed\n  left: []',
    ),
    (
        # a read keyed by the payee in the resend
        "resend-reads-the-payees-record",
        [(_N, '    let ask = Ask::Resend { at, paid: &paid };', '    #[cfg(test)] // as the reader itself\n    super::pool_read::final_scan(sdk, &r.chain, &r.token, &on.ua, None).await?;\n    let ask = Ask::Resend { at, paid: &paid };')],
        sdk_test(f"{_NT}::deposit_for_another_owner_resent_and_imported", POOL),
        "a read beside the scan's",
    ),
    (
        # the key hash kept with the payment not used
        "resend-takes-the-requests-own-hash",
        [(_C, '"keptKemPkHash": kem_pk_hash,', '"keptKemPkHash": fld(request, "kemPkHash").as_str().unwrap_or(kem_pk_hash),')],
        sdk_test(f"{_NT}::deposit_for_another_owner_resent_and_imported", POOL),
        'key: Ok(',
    ),
]
