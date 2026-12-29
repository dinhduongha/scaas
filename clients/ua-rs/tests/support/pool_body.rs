// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! A pool command's own decoding of a valid body (ZAP-0076; the PQZ pool's PQP-0115).
use scaas_ua::wallet::{Error, Result};
use serde_json::Value;

/// `call`'s answer to `body`, the positive control. Then, one change at a time, each field of the objects at `objects`
/// (JSON pointers): renamed, `Argument`; left out, `Argument`, but for one of `optional`, whose absence is read as another
/// answer or refused by another name.
pub fn decoded(
    cmd: &str,
    body: &Value,
    objects: &[&str],
    optional: &[&str],
    call: impl Fn(&[u8]) -> Result<String>,
) -> Value {
    let read = |b: &Value| call(b.to_string().as_bytes());
    let good = read(body).unwrap_or_else(|e| panic!("{cmd}: a valid body refused: {e:?}"));
    for at in objects {
        let names: Vec<String> = body
            .pointer(at)
            .unwrap()
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect();
        assert!(!names.is_empty(), "{cmd}: no field at {at:?}");
        for k in names {
            let mut b = body.clone();
            let o = b.pointer_mut(at).unwrap().as_object_mut().unwrap();
            let v = o.remove(&k).unwrap();
            let left_out = read(&b);
            if optional.contains(&k.as_str()) {
                assert_ne!(left_out.as_ref(), Ok(&good), "{cmd}: {at}/{k} is not read");
                assert_ne!(left_out.err(), Some(Error::Argument), "{cmd}: {at}/{k}");
            } else {
                assert_eq!(
                    left_out.err(),
                    Some(Error::Argument),
                    "{cmd}: {at}/{k} left out"
                );
            }
            b.pointer_mut(at).unwrap()[format!("{k}X")] = v;
            assert_eq!(
                read(&b).err(),
                Some(Error::Argument),
                "{cmd}: {at}/{k} renamed"
            );
        }
    }
    serde_json::from_str(&good).unwrap()
}
