// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! A minimal JSON reader for the pool vector rows (the crate takes no JSON dependency, D11): objects, arrays,
//! non-negative integers, strings without escapes, booleans, null. Test code only.
#![allow(dead_code)]

use pqzh_ligero::fq::Fq;

#[derive(Debug, Clone, PartialEq)]
pub enum J {
    Num(u64),
    Str(String),
    Bool(bool),
    Null,
    Arr(Vec<J>),
    Obj(Vec<(String, J)>),
}

impl J {
    pub fn get(&self, k: &str) -> &J {
        match self {
            J::Obj(v) => {
                &v.iter()
                    .find(|(n, _)| n == k)
                    .unwrap_or_else(|| panic!("no key {k}"))
                    .1
            }
            _ => panic!("not an object at {k}"),
        }
    }
    pub fn arr(&self) -> &[J] {
        match self {
            J::Arr(v) => v,
            _ => panic!("not an array"),
        }
    }
    pub fn u64(&self) -> u64 {
        match self {
            J::Num(n) => *n,
            _ => panic!("not a number"),
        }
    }
    pub fn str(&self) -> &str {
        match self {
            J::Str(s) => s,
            _ => panic!("not a string"),
        }
    }
    pub fn fqs(&self) -> Vec<Fq> {
        self.arr().iter().map(|x| Fq(x.u64())).collect()
    }
    pub fn fq<const N: usize>(&self) -> [Fq; N] {
        self.fqs().try_into().expect("length")
    }
}

pub fn parse(s: &str) -> J {
    let b = s.as_bytes();
    let mut i = 0;
    let v = value(b, &mut i);
    ws(b, &mut i);
    assert_eq!(i, b.len(), "trailing bytes");
    v
}

fn ws(b: &[u8], i: &mut usize) {
    while *i < b.len() && b[*i].is_ascii_whitespace() {
        *i += 1;
    }
}

fn lit(b: &[u8], i: &mut usize, w: &str, v: J) -> J {
    assert!(b[*i..].starts_with(w.as_bytes()), "bad literal at {i}");
    *i += w.len();
    v
}

fn string(b: &[u8], i: &mut usize) -> String {
    *i += 1;
    let s = *i;
    while b[*i] != b'"' {
        assert_ne!(b[*i], b'\\', "escapes are not read");
        *i += 1;
    }
    *i += 1;
    String::from_utf8(b[s..*i - 1].to_vec()).unwrap()
}

fn value(b: &[u8], i: &mut usize) -> J {
    ws(b, i);
    match b[*i] {
        b'{' => {
            *i += 1;
            let mut v = vec![];
            loop {
                ws(b, i);
                if b[*i] == b'}' {
                    *i += 1;
                    return J::Obj(v);
                }
                let k = string(b, i);
                ws(b, i);
                assert_eq!(b[*i], b':');
                *i += 1;
                v.push((k, value(b, i)));
                ws(b, i);
                if b[*i] == b',' {
                    *i += 1;
                }
            }
        }
        b'[' => {
            *i += 1;
            let mut v = vec![];
            loop {
                ws(b, i);
                if b[*i] == b']' {
                    *i += 1;
                    return J::Arr(v);
                }
                v.push(value(b, i));
                ws(b, i);
                if b[*i] == b',' {
                    *i += 1;
                }
            }
        }
        b'"' => J::Str(string(b, i)),
        b't' => lit(b, i, "true", J::Bool(true)),
        b'f' => lit(b, i, "false", J::Bool(false)),
        b'n' => lit(b, i, "null", J::Null),
        _ => {
            let s = *i;
            while *i < b.len() && b[*i].is_ascii_digit() {
                *i += 1;
            }
            J::Num(
                std::str::from_utf8(&b[s..*i])
                    .unwrap()
                    .parse()
                    .expect("a non-negative integer"),
            )
        }
    }
}

/// the pool vector file `<dir>/<file>` of this build's set (smartcontracts/vectors/pqz-pool/<set>/)
pub fn pool_vectors(file: &str) -> J {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../smartcontracts/vectors/pqz-pool")
        .join(pqzh_ligero::set::NAME)
        .join(file);
    parse(&std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display())))
}
