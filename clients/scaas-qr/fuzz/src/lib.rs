// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The libFuzzer target over every decode path of `scaas-qr`: the first byte names the path (modulo their count), the rest is what
//! was scanned, pasted or handed over. A panic aborts, which libFuzzer reports. On every input: the same answer twice, and what
//! is accepted gives, written again, the bytes or the text that was read, so nothing has two forms. UNAUDITED.
use scaas_qr::{
    part_from_uri, part_to_uri, ChainKey, ChainKeys, ChainPair, Payload, QrError, DATA, FILE, LINES,
};
use std::sync::OnceLock;

/// `SQ`, version 1: before each part of [`batch`] input.
const JOINT: &[u8] = b"SQ\x01";

fn die(msg: &str) -> ! {
    eprintln!("qr-fuzz FINDING: {msg}");
    std::process::abort()
}

/// The table of the fuzzer's own: `[a-c]`, chain id 1 to 3, chain uid 32 bytes of the same number.
fn keys() -> &'static ChainKeys {
    static K: OnceLock<ChainKeys> = OnceLock::new();
    K.get_or_init(|| {
        let row = |(key, n): (&str, u8)| ChainKey {
            key: key.into(),
            pair: ChainPair {
                chain_uid: [n; 32],
                chain_id: Some(n.into()),
            },
        };
        let rows = [("a", 1), ("b", 2), ("c", 3)].map(row).to_vec();
        ChainKeys::new(rows).unwrap_or_else(|_| die("no table"))
    })
}

fn twice<T: PartialEq>(f: impl Fn() -> Result<T, QrError>) -> Option<T> {
    let a = f();
    if a != f() {
        die("another answer the second time");
    }
    a.ok()
}

/// What was accepted reads back from each of its own forms.
fn whole(p: &Payload) {
    let parts = p
        .parts(DATA)
        .unwrap_or_else(|_| die("an accepted payload has no parts"));
    if Payload::from_parts(&parts).as_ref() != Ok(p) {
        die("its parts are another payload");
    }
    let text = p
        .to_text(DATA)
        .unwrap_or_else(|_| die("an accepted payload has no text"));
    if Payload::from_text(&text).as_ref() != Ok(p) {
        die("its text is another payload");
    }
    if let Ok(line) = p.readable(keys()) {
        if Payload::from_readable(&line, keys()).as_ref() != Ok(p) {
            die("its readable form is another payload");
        }
    }
}

fn one(data: &[u8]) {
    let Some((&path, rest)) = data.split_first() else {
        return;
    };
    let text = || std::str::from_utf8(rest).ok();
    match path % 5 {
        // one part's canonical bytes
        0 => {
            if let Some(p) = twice(|| Payload::from_parts(&[rest])) {
                if p.parts(DATA).as_deref() != Ok(&[rest.to_vec()][..]) {
                    die("another encoding of a payload accepted");
                }
                whole(&p);
            }
        }
        // several, cut where each begins
        1 => {
            let at: Vec<usize> = (0..rest.len())
                .filter(|i| rest[*i..].starts_with(JOINT))
                .collect();
            let ends = at.iter().skip(1).copied().chain([rest.len()]);
            let parts: Vec<&[u8]> = at.iter().zip(ends).map(|(a, b)| &rest[*a..b]).collect();
            if let Some(p) = twice(|| Payload::from_parts(&parts)) {
                if parts.len() > LINES {
                    die("more parts than the bound accepted");
                }
                whole(&p);
            }
        }
        2 => {
            let Some(t) = text() else { return };
            if let Some(b) = twice(|| part_from_uri(t)) {
                if part_to_uri(&b) != t {
                    die("two texts of one part");
                }
            }
        }
        3 => {
            let Some(t) = text() else { return };
            if let Some(p) = twice(|| Payload::from_paste(t, keys())) {
                if t.len() > FILE {
                    die("a text past the bound accepted");
                }
                whole(&p);
            }
        }
        _ => {
            let Some(t) = text() else { return };
            if let Some(p) = twice(|| Payload::from_readable(t, keys())) {
                if p.readable(keys()).as_deref() != Ok(t) {
                    die("two readable forms of one payload");
                }
                whole(&p);
            }
        }
    }
}

/// libFuzzer's entry point.
///
/// # Safety
/// libFuzzer passes `size` readable bytes at `data`.
#[no_mangle]
pub unsafe extern "C" fn LLVMFuzzerTestOneInput(data: *const u8, size: usize) -> i32 {
    if size > 0 {
        one(std::slice::from_raw_parts(data, size));
    }
    0
}
