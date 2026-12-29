// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The CBOR subset of the format (CLI-QR-0002, the QR spec's §4.2): RFC 8949 core deterministic encoding, restricted to maps
//! with text keys, unsigned integers, byte strings, printable ASCII text, arrays and the two booleans. Depth, counts and lengths
//! are checked before anything is allocated (CLI-QR-0003).
use crate::QrError;

/// Maps and arrays inside one another, the outermost map the first.
pub const DEPTH: usize = 9;
/// The entries of one map.
pub const MAP: u64 = 64;
/// The elements of one array.
pub const ARRAY: u64 = 256;

#[derive(Clone, PartialEq, Eq)]
pub(crate) enum Value {
    Uint(u64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Value>),
    /// in the order written; [`encode`] sorts
    Map(Vec<(String, Value)>),
    Bool(bool),
}

struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: u64) -> Result<&'a [u8], QrError> {
        let n = usize::try_from(n).map_err(|_| QrError::Malformed)?;
        let (a, b) = self.rest.split_at_checked(n).ok_or(QrError::Malformed)?;
        self.rest = b;
        Ok(a)
    }

    /// A head: its major type and its argument, in any width (the shortest is checked by the re-encoding).
    fn head(&mut self) -> Result<(u8, u64), QrError> {
        let b = *self.take(1)?.first().ok_or(QrError::Malformed)?;
        let (major, low) = (b >> 5, b & 0x1f);
        let arg = match low {
            0..=23 => u64::from(low),
            24..=27 => self
                .take(1 << (low - 24))?
                .iter()
                .fold(0, |a, x| (a << 8) | u64::from(*x)),
            // reserved, or an indefinite length
            _ => return Err(QrError::Malformed),
        };
        // a simple value or a float in a wider form is not in the subset
        if major == 7 && low > 23 {
            return Err(QrError::Malformed);
        }
        Ok((major, arg))
    }

    fn text(&mut self, n: u64) -> Result<String, QrError> {
        let b = self.take(n)?;
        if !b.iter().all(|c| (0x20..=0x7e).contains(c)) {
            return Err(QrError::Malformed);
        }
        String::from_utf8(b.to_vec()).map_err(|_| QrError::Malformed)
    }

    /// The next value, `left` levels still open to it.
    fn value(&mut self, left: usize) -> Result<Value, QrError> {
        let (major, n) = self.head()?;
        let inner = left.checked_sub(1);
        Ok(match major {
            0 => Value::Uint(n),
            2 => Value::Bytes(self.take(n)?.to_vec()),
            3 => Value::Text(self.text(n)?),
            4 => {
                let inner = inner.ok_or(QrError::Depth)?;
                if n > ARRAY {
                    return Err(QrError::TooLarge);
                }
                // no capacity from the declared count: an element takes a byte at least
                let mut v = vec![];
                for _ in 0..n {
                    v.push(self.value(inner)?);
                }
                Value::Array(v)
            }
            5 => {
                let inner = inner.ok_or(QrError::Depth)?;
                if n > MAP {
                    return Err(QrError::TooLarge);
                }
                let mut m: Vec<(String, Value)> = vec![];
                for _ in 0..n {
                    let (3, len) = self.head()? else {
                        return Err(QrError::Malformed);
                    };
                    let key = self.text(len)?;
                    if m.iter().any(|(k, _)| *k == key) {
                        return Err(QrError::FieldDuplicate);
                    }
                    m.push((key, self.value(inner)?));
                }
                Value::Map(m)
            }
            7 if n == 20 || n == 21 => Value::Bool(n == 21),
            // a negative integer, a tag, any other simple value
            _ => return Err(QrError::Malformed),
        })
    }
}

/// The one map `bytes` are, at most `max` of them. A difference to its own encoding is `QrNotCanonical`.
pub(crate) fn decode(bytes: &[u8], max: usize) -> Result<Vec<(String, Value)>, QrError> {
    if bytes.len() > max {
        return Err(QrError::TooLarge);
    }
    let mut r = Reader { rest: bytes };
    let v = r.value(DEPTH)?;
    if !r.rest.is_empty() {
        return Err(QrError::Malformed);
    }
    let Value::Map(m) = v else {
        return Err(QrError::Malformed);
    };
    if encode(&m) != bytes {
        return Err(QrError::NotCanonical);
    }
    Ok(m)
}

fn head(out: &mut Vec<u8>, major: u8, n: u64) {
    let b = n.to_be_bytes();
    let (low, tail) = match n {
        0..=23 => (n as u8, &b[8..]),
        24..=0xff => (24, &b[7..]),
        0x100..=0xffff => (25, &b[6..]),
        0x1_0000..=0xffff_ffff => (26, &b[4..]),
        _ => (27, &b[..]),
    };
    out.push(major << 5 | low);
    out.extend_from_slice(tail);
}

fn put(out: &mut Vec<u8>, v: &Value) {
    match v {
        Value::Uint(n) => head(out, 0, *n),
        Value::Bytes(b) => {
            head(out, 2, b.len() as u64);
            out.extend_from_slice(b);
        }
        Value::Text(t) => {
            head(out, 3, t.len() as u64);
            out.extend_from_slice(t.as_bytes());
        }
        Value::Array(a) => {
            head(out, 4, a.len() as u64);
            a.iter().for_each(|v| put(out, v));
        }
        Value::Map(m) => put_map(out, m),
        Value::Bool(b) => out.push(0xf4 | u8::from(*b)),
    }
}

fn put_map(out: &mut Vec<u8>, m: &[(String, Value)]) {
    head(out, 5, m.len() as u64);
    let mut m: Vec<_> = m.iter().collect();
    // the order of the encoded keys: a longer text has a greater head
    m.sort_by_key(|(k, _)| (k.len(), k.as_str()));
    for (k, v) in m {
        head(out, 3, k.len() as u64);
        out.extend_from_slice(k.as_bytes());
        put(out, v);
    }
}

pub(crate) fn encode(m: &[(String, Value)]) -> Vec<u8> {
    let mut out = vec![];
    put_map(&mut out, m);
    out
}

/// A map being read field by field: what is left at the end is unknown.
pub(crate) struct Fields(Vec<(String, Value)>);

impl Fields {
    pub fn of(m: Vec<(String, Value)>) -> Self {
        Fields(m)
    }

    pub fn holds(&self, name: &str) -> bool {
        self.0.iter().any(|(k, _)| k == name)
    }

    fn take(&mut self, name: &str) -> Option<Value> {
        let i = self.0.iter().position(|(k, _)| k == name)?;
        Some(self.0.swap_remove(i).1)
    }

    pub fn end(self) -> Result<(), QrError> {
        match self.0.is_empty() {
            true => Ok(()),
            false => Err(QrError::FieldUnknown),
        }
    }

    /// What is left, by its names.
    pub fn rest(self) -> Vec<(String, Value)> {
        self.0
    }

    pub fn uint(&mut self, name: &str) -> Result<Option<u64>, QrError> {
        match self.take(name) {
            None => Ok(None),
            Some(Value::Uint(n)) => Ok(Some(n)),
            Some(_) => Err(QrError::Malformed),
        }
    }

    pub fn bytes(&mut self, name: &str) -> Result<Option<Vec<u8>>, QrError> {
        match self.take(name) {
            None => Ok(None),
            Some(Value::Bytes(b)) => Ok(Some(b)),
            Some(_) => Err(QrError::Malformed),
        }
    }

    pub fn word(&mut self, name: &str) -> Result<Option<[u8; 32]>, QrError> {
        self.bytes(name)?
            .map(|b| b.try_into().map_err(|_| QrError::Malformed))
            .transpose()
    }

    pub fn bool(&mut self, name: &str) -> Result<Option<bool>, QrError> {
        match self.take(name) {
            None => Ok(None),
            Some(Value::Bool(b)) => Ok(Some(b)),
            Some(_) => Err(QrError::Malformed),
        }
    }

    /// A text of at most `max` bytes.
    pub fn text(&mut self, name: &str, max: usize) -> Result<Option<String>, QrError> {
        match self.take(name) {
            None => Ok(None),
            Some(Value::Text(t)) if t.len() > max => Err(QrError::TooLarge),
            Some(Value::Text(t)) => Ok(Some(t)),
            Some(_) => Err(QrError::Malformed),
        }
    }

    pub fn map(&mut self, name: &str) -> Result<Option<Fields>, QrError> {
        match self.take(name) {
            None => Ok(None),
            Some(Value::Map(m)) => Ok(Some(Fields(m))),
            Some(_) => Err(QrError::Malformed),
        }
    }

    pub fn array(&mut self, name: &str) -> Result<Option<Vec<Fields>>, QrError> {
        let Some(v) = self.take(name) else {
            return Ok(None);
        };
        let Value::Array(a) = v else {
            return Err(QrError::Malformed);
        };
        a.into_iter()
            .map(|v| match v {
                Value::Map(m) => Ok(Fields(m)),
                _ => Err(QrError::Malformed),
            })
            .collect::<Result<_, _>>()
            .map(Some)
    }
}
