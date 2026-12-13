# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# ruff: noqa: F821 (the names come from the core runner, which runs this file in its namespace)
"""Zether pool L0 mutants, task R6: loaded by runs/2026-12-02-zether-pool-l0-mutants.py into its namespace (its constants, helpers and TASKS), in the core's ORDER."""

# The L0 review's Codex rounds 5 and 6 (CX56 C-1, A-1, X-2, X-3; A-2 has none: two runs sharing one target's scratch
# name collide only under concurrency, which no single test run reproduces)
TASKS["R6"] = [
    r1("cx56-c1-contribution-keeps-label",
       [(SETUP, '            label: "contribution".into(),\n', "            label: t.label.clone(),\n")],
       "setup", "update_checks", "an update of the release string kept its label"),
    r1("cx56-a1-setup-input-link-followed",
       [(SETUP_BIN, '        Ok(m) if !m.file_type().is_file() => fail(format!("{path}: not a regular file")),\n',
         '        Ok(m) if false && !m.file_type().is_file() => fail(format!("{path}: not a regular file")),\n')],
       "release", "release_tools_refuse_links", "a linked input read"),
    # extract's input here is not the published transcript: unchecked, it stops at the pin and writes nothing, so the
    # test sees only the missing refusal (review N-1); contribute shows the write-through
    r1("cx56-a1-extract-output-unchecked",
       [(SETUP_BIN, '        ["extract", upstream, out] => {\n            let out = output(out);\n',
         '        ["extract", upstream, out] => {\n')],
       "release", "release_tools_refuse_links", "extract: the output link not refused"),
    r1("cx56-a1-contribute-output-unchecked",
       [(SETUP_BIN, '        ["contribute", inp, out] => {\n            let out = output(out);\n',
         '        ["contribute", inp, out] => {\n')],
       "release", "release_tools_refuse_links", "contribute changed the link's target"),
    r1("cx56-a1-release-link-followed",
       [(VEC, "    let b = read_file(transcript, &transcript.display().to_string())?;\n",
         '    let b = std::fs::read(transcript).map_err(|e| format!("MISSING {e}"))?;\n')],
       "release", "release_tools_refuse_links", "a linked input read"),
    r1("cx56-x2-command-compare-skipped",
       [(SETUP_BIN, "    if !same_extraction(made, &read(committed)) {\n", "    if false {\n")],
       "release", "extract_compare_refuses_a_changed_extraction", "a changed extraction accepted"),
    ("cx56-x3-unknown-name-run",
     [("runs/mutants_lib.py", "    if unknown:  #", "    if False:  #")],
     "python3 -I runs/test_mutants_lib.py", "not refused"),
]
