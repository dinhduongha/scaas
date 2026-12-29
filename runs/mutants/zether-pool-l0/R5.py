# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the core runner, which runs this file in its namespace)
"""Zether pool L0 mutants, task R5: loaded by runs/2026-12-02-zether-pool-l0-mutants.py into its namespace (its constants, helpers and TASKS), in the core's ORDER."""

# The L0 review's round 5 (Fable R5-1, R5-3): the release transcript and the release checks
SETUP_BIN = f"{POOL}/src/bin/zether-pool-setup.rs"
TASKS["R5"] = [
    r1("r5-3-keys-compare-skipped",
       [(SETUP_BIN, '            if rows_json(&rows, &t) + "\\n" != String::from_utf8_lossy(&read(committed)) {\n',
         "            if false {\n")],
       "release", "keys_check_accepts_the_rows_and_refuses_an_edit", "a changed key row accepted"),
    r1("r5-3-keys-compare-always",
       [(SETUP_BIN, '            if rows_json(&rows, &t) + "\\n" != String::from_utf8_lossy(&read(committed)) {\n',
         "            if true {\n")],
       "release", "keys_check_accepts_the_rows_and_refuses_an_edit", "the committed key rows refused"),
    r1("r5-3-release-compare-skipped",
       [(VEC, '        if read_in(dir, "proofs-release.json")? != text.as_bytes() {\n', "        if false {\n")],
       "release", "release_check_accepts_the_rows_and_refuses_an_edit", "a changed proof row accepted"),
    r1("r5-3-release-compare-always",
       [(VEC, '        if read_in(dir, "proofs-release.json")? != text.as_bytes() {\n', "        if true {\n")],
       "release", "release_check_accepts_the_rows_and_refuses_an_edit", "the committed release rows refused"),
    r1("r5-3-release-pin-unchecked",
       [(VEC, "    if digest != setup::POOL_TRANSCRIPT_SHA256 {\n", "    if false {\n")],
       "release", "release_refuses_another_transcript", "a changed point accepted"),
    r1("r5-3-label-always-release",
       [(SETUP, "    if *sha256 == POOL_TRANSCRIPT_SHA256 {\n", "    if true {\n")],
       "release", "release_label_only_for_the_pinned_hash", "left: \"release\""),
    r1("r5-1-extract-unpinned",
       [(SETUP, "    if <[u8; 32]>::from(Sha256::digest(upstream)) != EIP4844_TRANSCRIPT_SHA256 {\n", "    if false {\n")],
       "setup", "extract_refuses_another_file", "an input other than the published transcript extracted"),
    # review round 6 (Fable R6-2): extract --check's compare
    r1("r6-2-extract-compare-always",
       [(SETUP, "    made.as_bytes() == committed\n", "    true\n")],
       "release", "extract_check_compares_every_byte", "an extraction with a changed point accepted"),
]
