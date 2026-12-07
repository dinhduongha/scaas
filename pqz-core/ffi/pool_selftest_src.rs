// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// The pool self-test's source rows (PQP-0051; pqz-pool L0 Task 21): `build.rs` includes this file (`include!`) to read
// the proofs it compiles in, `tests/ffi.rs` loads it as a module to test the loader itself (Codex V-7). UNAUDITED.

/// `(matrix, statement, proof)` of each valid source row of `dir/selftest.json` (the vectors' `sources`, the
/// `RAGEQUIT-PUB` C0 row under each pool id, MDS first), the proof bytes read from the row's `proofFile` (plan D9: no
/// copy). A source row that stores no proof bytes (no `proofFile`, a `keccak256` only) is `SelftestRowWithoutBytes`.
#[allow(dead_code)]
pub type PoolSource = (String, Vec<u8>, Vec<u8>);

/// The valid source rows as [`PoolSource`]s, one per matrix, in order `mds`, `p2`.
#[allow(dead_code)]
pub fn pool_sources(dir: &std::path::Path) -> Result<Vec<PoolSource>, String> {
    let text = std::fs::read_to_string(dir.join("selftest.json"))
        .map_err(|e| format!("{}: {e}", dir.join("selftest.json").display()))?;
    let field = |line: &str, key: &str| -> Option<String> {
        let k = format!("\"{key}\":\"");
        let at = line.find(&k)? + k.len();
        Some(line[at..at + line[at..].find('"')?].to_string())
    };
    // L0 review Fable V-6: an even count of hex digits only (`from_str_radix` alone takes `+f`; an odd length sliced
    // past the end)
    let unhex = |h: &str| -> Result<Vec<u8>, String> {
        let h = h.strip_prefix("0x").ok_or("hex without 0x")?;
        if h.len() % 2 != 0 || !h.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Err("hex: not an even count of hex digits".into());
        }
        (0..h.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&h[i..i + 2], 16).map_err(|e| e.to_string()))
            .collect()
    };
    let mut out = Vec::new();
    for line in text.lines().filter(|l| l.contains("\"matrix\":")) {
        let m = field(line, "matrix").ok_or("a source row without matrix")?;
        let valid = line.contains("\"valid\":true");
        let Some(pf) = field(line, "proofFile") else {
            return Err(format!(
                "SelftestRowWithoutBytes: the {m} {} source row stores no proof bytes",
                if valid { "valid" } else { "invalid" }
            ));
        };
        if !valid {
            continue;
        }
        // L0 review group 14 (Codex E-9): the proof's file name is the one its matrix implies, a regular file (not a
        // symlink) under `dir`, so a malformed row cannot direct the build's reads outside the vectors
        if pf != format!("proofs/RAGEQUIT-PUB-A0C0L0U0-{m}.bin.json") {
            return Err(format!(
                "the {m} source row's proofFile {pf:?} is not its matrix's"
            ));
        }
        let meta = std::fs::symlink_metadata(dir.join(&pf)).map_err(|e| format!("{pf}: {e}"))?;
        if !meta.file_type().is_file() {
            return Err(format!("{pf}: not a regular file"));
        }
        // L0+L1 review cx E-5: every component, not only the last: the file's canonical path is under the directory's
        // (a linked `proofs` resolves elsewhere)
        let canon = |p: &std::path::Path| {
            std::fs::canonicalize(p).map_err(|e| format!("{}: {e}", p.display()))
        };
        if !canon(&dir.join(&pf))?.starts_with(canon(dir)?) {
            return Err(format!("{pf}: resolves outside the vectors directory"));
        }
        let stmt = unhex(&field(line, "stmt").ok_or("a source row without stmt")?)?;
        let pj = std::fs::read_to_string(dir.join(&pf)).map_err(|e| format!("{pf}: {e}"))?;
        let k = "\"proof\": \"";
        let at = pj.find(k).ok_or(format!("{pf}: no proof"))? + k.len();
        let proof = unhex(&pj[at..at + pj[at..].find('"').ok_or("unterminated proof")?])?;
        out.push((m, stmt, proof));
    }
    let ms: Vec<&str> = out.iter().map(|x| x.0.as_str()).collect();
    if ms != ["mds", "p2"] {
        return Err(format!(
            "selftest.json: the valid source rows are {ms:?}, not [mds, p2]"
        ));
    }
    Ok(out)
}
