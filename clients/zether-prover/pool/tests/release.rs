// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Task 17 Step 3 (reviews Z-13, Z-14, R5-1, R5-3): the committed release files. `srs/eip4844-2p15.json` is the
//! release's final transcript, the file `setup::POOL_TRANSCRIPT_SHA256` names; `keys-release.json` holds 19 key rows,
//! circuits 0–18, each `"srs": "release"`, its digest the sha256 of its preimage and equal to `keys::POOL_KEY_DIGESTS`;
//! `proofs-release.json` holds one proof row per circuit 0–18 under them. The tools' checks run here on every CI run
//! over the committed transcript (no network): `zether-pool-setup keys --check` and `zether-pool-vectors release
//! --check` accept the committed rows and refuse an edited row or another transcript. UNAUDITED.

use serde_json::Value;
use sha2::{Digest, Sha256};
use zether_pool::keys::POOL_KEY_DIGESTS;
use zether_pool::setup::{label_of, POOL_TRANSCRIPT_SHA256};

fn read(n: &str) -> (Vec<u8>, Value) {
    let p = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../smartcontracts/vectors/zether-pool/"
    )
    .to_string()
        + n;
    let b = std::fs::read(&p).unwrap();
    let v = serde_json::from_slice(&b).unwrap();
    (b, v)
}

fn bytes(v: &Value) -> Vec<u8> {
    hex::decode(&v.as_str().unwrap()[2..]).unwrap()
}

#[test]
fn release_rows_are_pinned() {
    let (kb, keys) = read("keys-release.json");
    let rows = keys.as_array().unwrap();
    assert_eq!(rows.len(), 19);
    for (i, r) in rows.iter().enumerate() {
        assert_eq!(r["circuitId"], i as u64);
        assert_eq!(r["srs"], "release");
        let d = bytes(&r["digest"]);
        assert_eq!(
            Sha256::digest(bytes(&r["preimage"])).to_vec(),
            d,
            "circuit {i}: digest"
        );
        assert_eq!(d, POOL_KEY_DIGESTS[i], "circuit {i}: POOL_KEY_DIGESTS");
    }
    let (_, proofs) = read("proofs-release.json");
    assert_eq!(
        proofs["inputs"]["keys-release.json"],
        hex::encode(Sha256::digest(&kb))
    );
    assert_eq!(bytes(&proofs["transcriptSha256"]), POOL_TRANSCRIPT_SHA256);
    let ids: Vec<u64> = proofs["rows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["circuitId"].as_u64().unwrap())
        .collect();
    assert_eq!(
        ids,
        (0..=18).collect::<Vec<_>>(),
        "one release proof per circuit"
    );
    assert!(proofs["rows"]
        .as_array()
        .unwrap()
        .iter()
        .all(|r| r["srs"] == "release"));
}

/// Only the pinned transcript is labelled `"release"` (review Z-13); any other file by its own hash.
#[test]
fn release_label_only_for_the_pinned_hash() {
    assert_eq!(label_of(&POOL_TRANSCRIPT_SHA256), "release");
    let mut other = POOL_TRANSCRIPT_SHA256;
    other[31] ^= 1;
    assert_eq!(label_of(&other), format!("sha256:{}", hex::encode(other)));
}

/// The committed release files, `srs/eip4844-2p15.json` among them.
fn vec_dir() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../smartcontracts/vectors/zether-pool")
}

/// A fresh directory of its own under the target's temp dir (create_dir fails on an existing name).
#[cfg(feature = "test-hooks")]
fn fresh(name: &str) -> std::path::PathBuf {
    (0..)
        .map(|i| std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{i}")))
        .find(|t| match std::fs::create_dir(t) {
            Ok(()) => true,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => false,
            Err(e) => panic!("{e}"),
        })
        .unwrap()
}

/// `text` with the hex digit after the first `after` changed: one row, or one point, edited.
#[cfg(feature = "test-hooks")]
fn flip(text: &str, after: &str) -> String {
    let i = text.find(after).expect("the anchor") + after.len();
    let c = if &text[i..=i] == "0" { "1" } else { "0" };
    format!("{}{c}{}", &text[..i], &text[i + 1..])
}

#[cfg(feature = "test-hooks")]
fn run(bin: &str, args: &[&str]) -> (bool, String) {
    let o = std::process::Command::new(bin)
        .args(args)
        .output()
        .expect("runs");
    let text = String::from_utf8_lossy(&o.stdout).to_string() + &String::from_utf8_lossy(&o.stderr);
    (o.status.success(), text)
}

#[cfg(feature = "test-hooks")]
const SETUP: &str = env!("CARGO_BIN_EXE_zether-pool-setup");

fn path(p: &std::path::Path) -> String {
    p.to_str().unwrap().to_string()
}

fn transcript() -> String {
    path(&vec_dir().join("srs/eip4844-2p15.json"))
}

/// Review R5-1: the committed final transcript is the file `POOL_TRANSCRIPT_SHA256` names.
#[test]
fn the_committed_transcript_is_the_pin() {
    let b = std::fs::read(transcript()).unwrap();
    assert_eq!(<[u8; 32]>::from(Sha256::digest(&b)), POOL_TRANSCRIPT_SHA256);
}

/// Review R5-3: `keys --check` over the committed transcript accepts the committed rows (control) and refuses them with
/// one row changed.
#[cfg(feature = "test-hooks")]
#[test]
fn keys_check_accepts_the_rows_and_refuses_an_edit() {
    let pin = hex::encode(POOL_TRANSCRIPT_SHA256);
    let rows = path(&vec_dir().join("keys-release.json"));
    let (ok, out) = run(SETUP, &["keys", "--check", &transcript(), &pin, &rows]);
    assert!(ok, "the committed key rows refused: {out}");
    let t = fresh("keys-check");
    let edited = flip(&std::fs::read_to_string(&rows).unwrap(), "\"digest\": \"0x");
    std::fs::write(t.join("keys-release.json"), edited).unwrap();
    let (ok, out) = run(
        SETUP,
        &[
            "keys",
            "--check",
            &transcript(),
            &pin,
            &path(&t.join("keys-release.json")),
        ],
    );
    assert!(!ok, "a changed key row accepted");
    assert!(out.contains("the key rows differ"), "{out}");
    std::fs::remove_dir_all(&t).unwrap();
}

/// Review R5-3: a transcript with one point changed, or a wrong sha256 argument, is refused before any key is made.
#[cfg(feature = "test-hooks")]
#[test]
fn keys_refuse_another_transcript() {
    let pin = hex::encode(POOL_TRANSCRIPT_SHA256);
    let t = fresh("keys-point");
    let edited = flip(
        &std::fs::read_to_string(transcript()).unwrap(),
        "\"G1Powers\": [\n      \"0x",
    );
    std::fs::write(t.join("t.json"), edited).unwrap();
    let (ok, out) = run(SETUP, &["keys", &path(&t.join("t.json")), &pin]);
    assert!(
        !ok && out.contains("expected"),
        "a changed point accepted: {out}"
    );
    let mut other = POOL_TRANSCRIPT_SHA256;
    other[0] ^= 1;
    let (ok, out) = run(SETUP, &["keys", &transcript(), &hex::encode(other)]);
    assert!(
        !ok && out.contains("expected"),
        "a wrong sha256 argument accepted: {out}"
    );
    std::fs::remove_dir_all(&t).unwrap();
}

#[cfg(feature = "test-hooks")]
const VECTORS: &str = env!("CARGO_BIN_EXE_zether-pool-vectors");

/// Review R5-3: `release --check` over the committed transcript accepts the committed rows (control) and refuses them
/// with one proof row changed.
#[cfg(feature = "test-hooks")]
#[test]
fn release_check_accepts_the_rows_and_refuses_an_edit() {
    let (ok, out) = run(VECTORS, &["release", "--check", &transcript()]);
    assert!(ok, "the committed release rows refused: {out}");
    let t = fresh("release-check");
    std::fs::copy(
        vec_dir().join("keys-release.json"),
        t.join("keys-release.json"),
    )
    .unwrap();
    let proofs = std::fs::read_to_string(vec_dir().join("proofs-release.json")).unwrap();
    std::fs::write(
        t.join("proofs-release.json"),
        flip(&proofs, "\"proof\": \"0x"),
    )
    .unwrap();
    let (ok, out) = run(VECTORS, &["release", "--check", &transcript(), &path(&t)]);
    assert!(!ok, "a changed proof row accepted");
    assert!(out.contains("MISMATCH proofs-release.json"), "{out}");
    std::fs::remove_dir_all(&t).unwrap();
}

/// Review R5-3: `release` refuses a transcript with one point changed (`NOT_RELEASE`), before any key is made.
#[cfg(feature = "test-hooks")]
#[test]
fn release_refuses_another_transcript() {
    let t = fresh("release-point");
    let edited = flip(
        &std::fs::read_to_string(transcript()).unwrap(),
        "\"G1Powers\": [\n      \"0x",
    );
    std::fs::write(t.join("t.json"), edited).unwrap();
    let (ok, out) = run(VECTORS, &["release", "--check", &path(&t.join("t.json"))]);
    assert!(
        !ok && out.contains("NOT_RELEASE"),
        "a changed point accepted: {out}"
    );
    std::fs::remove_dir_all(&t).unwrap();
}

/// Review R6-2: `extract --check`'s compare (`setup::same_extraction`) accepts the committed file as its own
/// extraction (control) and refuses it with one point changed.
#[cfg(feature = "test-hooks")]
#[test]
fn extract_check_compares_every_byte() {
    let text = std::fs::read_to_string(transcript()).unwrap();
    assert!(
        zether_pool::setup::same_extraction(&text, text.as_bytes()),
        "the committed file refused"
    );
    let edited = flip(&text, "\"G2Powers\": [\n      \"0x");
    assert!(
        !zether_pool::setup::same_extraction(&edited, text.as_bytes()),
        "an extraction with a changed point accepted"
    );
}

/// Review CX56 X-2: the command's own compare, `extract --compare <extraction> <committed>` (the step `extract --check`
/// runs after extracting): the committed file against itself is current (control); a copy with one point changed is
/// refused by name, nonzero.
#[cfg(feature = "test-hooks")]
#[test]
fn extract_compare_refuses_a_changed_extraction() {
    let (ok, out) = run(
        SETUP,
        &["extract", "--compare", &transcript(), &transcript()],
    );
    assert!(
        ok && out.contains("extraction current"),
        "the committed file refused: {out}"
    );
    let t = fresh("extract-compare");
    let edited = flip(
        &std::fs::read_to_string(transcript()).unwrap(),
        "\"G2Powers\": [\n      \"0x",
    );
    std::fs::write(t.join("e.json"), edited).unwrap();
    let (ok, out) = run(
        SETUP,
        &[
            "extract",
            "--compare",
            &path(&t.join("e.json")),
            &transcript(),
        ],
    );
    assert!(
        !ok && out.contains("differs from the extraction"),
        "a changed extraction accepted: {out}"
    );
    std::fs::remove_dir_all(&t).unwrap();
}

/// Review CX56 A-1 (the CX3 X-1 rule): the release tools read and write regular files only. A link to the right bytes
/// is refused as an input; a link at an output name is refused before anything is read. `contribute` shows the target
/// keeping its bytes; `extract` only the refusal: its input here is not the published transcript, so without the check
/// it stops at the input's pin and a write-through would need the 254 MB file (review N-1).
#[cfg(all(feature = "test-hooks", unix))]
#[test]
fn release_tools_refuse_links() {
    let t = fresh("release-links");
    let link = t.join("t.json");
    std::os::unix::fs::symlink(std::fs::canonicalize(transcript()).unwrap(), &link).unwrap();
    for (bin, args, says) in [
        (
            SETUP,
            vec!["extract", "--compare", &path(&link), &transcript()],
            "not a regular file",
        ),
        (
            SETUP,
            vec!["extract", "--compare", &transcript(), &path(&link)],
            "not a regular file",
        ),
        (
            VECTORS,
            vec!["release", "--check", &path(&link)],
            "NOT_A_FILE",
        ),
    ] {
        let (ok, out) = run(bin, &args);
        assert!(
            !ok && out.contains(says),
            "a linked input read: {args:?}: {out}"
        );
    }
    let victim = t.join("victim");
    std::fs::write(&victim, "keep").unwrap();
    let out_link = t.join("out.json");
    std::os::unix::fs::symlink(&victim, &out_link).unwrap();
    for cmd in ["extract", "contribute"] {
        let (ok, out) = run(SETUP, &[cmd, &transcript(), &path(&out_link)]);
        assert_eq!(
            std::fs::read(&victim).unwrap(),
            b"keep",
            "{cmd} changed the link's target"
        );
        assert!(
            !ok && out.contains("not a regular file"),
            "{cmd}: the output link not refused: {out}"
        );
    }
    std::fs::remove_dir_all(&t).unwrap();
}

/// The Zether pool L2 plan's Task 31 Step 0: a fresh directory holding `keys-release.json` and the ragequit fixture
/// (the release form reads both from its directory).
#[cfg(feature = "test-hooks")]
fn release_entry_dir(name: &str) -> std::path::PathBuf {
    let t = fresh(name);
    for f in ["keys-release.json", "ragequit-fixture.json"] {
        std::fs::copy(vec_dir().join(f), t.join(f)).unwrap();
    }
    t
}

/// Task 31 Step 0: `release <entry>` with no mode or with an unknown entry is usage (exit 2), nothing written.
#[cfg(feature = "test-hooks")]
#[test]
fn release_entry_usage() {
    let t = release_entry_dir("release-entry-usage");
    for args in [
        vec!["release", "ragequits"],
        vec!["release", "ragequits", "write", &transcript()],
        vec!["release", "nosuch", "write", &transcript(), &path(&t)],
    ] {
        let o = std::process::Command::new(VECTORS)
            .args(&args)
            .output()
            .unwrap();
        assert_eq!(o.status.code(), Some(2), "{args:?}");
        assert!(
            String::from_utf8_lossy(&o.stderr).contains("usage"),
            "{args:?}"
        );
    }
    assert!(!t.join("ragequit-entries.json").exists());
    std::fs::remove_dir_all(&t).unwrap();
}

/// Task 31 Step 0: the release form is refused by name, with no file written, over a transcript with one point changed
/// (`NOT_RELEASE`) and over a `keys-release.json` with the row of a circuit it proves changed, the first (16) or the
/// second (17; `MISMATCH keys-release.json`). The changed row of a circuit it does not prove (0) passes there, with the
/// same bytes written, and is refused by the plain `release`, which compares all 19. Over the committed pair it writes,
/// and a second run over the same fixture is byte-identical (`--check`).
#[cfg(feature = "test-hooks")]
#[test]
fn release_entry_refuses_another_string() {
    let t = release_entry_dir("release-entry-string");
    let edited = flip(
        &std::fs::read_to_string(transcript()).unwrap(),
        "\"G1Powers\": [\n      \"0x",
    );
    std::fs::write(t.join("t.json"), edited).unwrap();
    let (ok, out) = run(
        VECTORS,
        &[
            "release",
            "ragequits",
            "write",
            &path(&t.join("t.json")),
            &path(&t),
        ],
    );
    assert!(
        !ok && out.contains("NOT_RELEASE"),
        "a changed transcript accepted: {out}"
    );
    assert!(
        !t.join("ragequit-entries.json").exists(),
        "written after NOT_RELEASE"
    );
    let keys = std::fs::read_to_string(t.join("keys-release.json")).unwrap();
    let row_changed = |id: u8| {
        let at = keys
            .find(&format!("\"circuitId\": {id},"))
            .expect("the row");
        keys[..at].to_string() + &flip(&keys[at..], "\"vk\": \"0x")
    };
    for id in [16, 17] {
        std::fs::write(t.join("keys-release.json"), row_changed(id)).unwrap();
        let (ok, out) = run(
            VECTORS,
            &["release", "ragequits", "write", &transcript(), &path(&t)],
        );
        assert!(
            !ok && out.contains(&format!("MISMATCH keys-release.json: circuit {id}")),
            "a changed key row accepted: {out}"
        );
        assert!(
            !t.join("ragequit-entries.json").exists(),
            "written after a key mismatch"
        );
    }
    std::fs::write(t.join("keys-release.json"), row_changed(0)).unwrap();
    let (ok, out) = run(
        VECTORS,
        &["release", "ragequits", "write", &transcript(), &path(&t)],
    );
    assert!(ok, "the row of an unused circuit refused: {out}");
    let unused = std::fs::read(t.join("ragequit-entries.json")).unwrap();
    std::fs::remove_file(t.join("ragequit-entries.json")).unwrap();
    let (ok, out) = run(VECTORS, &["release", "write", &transcript(), &path(&t)]);
    assert!(
        !ok && out.contains("MISMATCH keys-release.json"),
        "the plain release accepted a changed key row: {out}"
    );
    assert!(
        !t.join("proofs-release.json").exists(),
        "written after a key mismatch"
    );
    std::fs::write(t.join("keys-release.json"), &keys).unwrap();
    let (ok, out) = run(
        VECTORS,
        &["release", "ragequits", "write", &transcript(), &path(&t)],
    );
    assert!(ok, "the release form refused: {out}");
    assert_eq!(
        std::fs::read(t.join("ragequit-entries.json")).unwrap(),
        unused,
        "another circuit's row changed the output"
    );
    // each row proved under its circuit's release key (the key rows' digests, not the test string's)
    let (_, krows) = read("keys-release.json");
    let rows: Value =
        serde_json::from_slice(&std::fs::read(t.join("ragequit-entries.json")).unwrap()).unwrap();
    assert_eq!(rows["srs"], "release");
    for r in rows["rows"].as_array().unwrap() {
        let id = r["circuitId"].as_u64().unwrap() as usize;
        assert_eq!(r["srs"], "release");
        assert_eq!(
            r["keyDigest"], krows[id]["digest"],
            "row {}: not its release key",
            r["name"]
        );
    }
    let (ok, out) = run(
        VECTORS,
        &["release", "ragequits", "--check", &transcript(), &path(&t)],
    );
    assert!(ok, "a second run differs: {out}");
    std::fs::remove_dir_all(&t).unwrap();
}
