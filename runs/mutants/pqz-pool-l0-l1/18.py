# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The pool L0 / L1 mutants of task 18 (runs/2026-12-02-pqz-pool-l0-l1-mutants.py loads this directory)."""

from _common import T18, VBIN

MUTANTS = [
    (
        "v-notes-skip-input-hash",
        # the notes stage's check (check_proofs repeats the line; re-anchored on the fix round's tree)
        [
            (
                VBIN,
                '        return vec!["MISSING notes.json".into()];\n    };\n    let mut bad = Vec::new();\n    for f in INPUTS {\n'
                '        let want = field(&have, f).unwrap_or("");\n        match fs::read(dir.join(f)) {\n'
                "            Ok(b) if sha256(&b) == want => {}",
                '        return vec!["MISSING notes.json".into()];\n    };\n    let mut bad = Vec::new();\n    for f in INPUTS {\n'
                '        let want = field(&have, f).unwrap_or("");\n        match fs::read(dir.join(f)) {\n'
                "            Ok(_) => {}",
            )
        ],
        T18,
        "notes_refuse_stale_derive",
    ),
]
