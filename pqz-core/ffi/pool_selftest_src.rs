// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
// The pool self-test's source rows (PQP-51; pqz-pool L0 Task 21): `build.rs` includes this file (`include!`) to read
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
    let unhex = |h: &str| -> Result<Vec<u8>, String> {
        let h = h.strip_prefix("0x").ok_or("hex without 0x")?;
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
