# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 2: the lean request's wire, both encodings, strict and bounded (VS-0001, VS-0005, VS-0007)."""

_P = f"{SVC}/src/lean.rs"
_DEPTH = """    if !depth_ok(body, depth) {
        return Err(refuse(
            "JSON_TOO_DEEP",
            format!("nested over {depth} below the outer object"),
        ));
    }
"""
_PARSE = "    let Tree(v) = serde_json::from_slice(body).map_err(|e| bad(e.to_string()))?;\n"
_LIMIT = """    if body.len() > limit {
        return Err(too_large(limit));
    }
"""
_READ = """    let r = match encoding {
        Encoding::Abi => from_abi(body)?,
        Encoding::Json => from_json(&tree(body, DEPTH)?)?,
    };
"""


def _m(name, old, new, file, test):
    return (name, [(_P, old, new)], svc(file, test), test)


TASKS["2"] = [
    _m(
        "depth-checked-after-parse",
        _DEPTH + _PARSE,
        _PARSE + _DEPTH,
        "lean_bounds",
        "json_depth_5_accepted_6_refused_before_materialising",
    ),
    _m(
        "limit-checked-after-read",
        _LIMIT + _READ,
        _READ + _LIMIT,
        "lean_bounds",
        "body_one_byte_over_limit_refused_before_parsing",
    ),
    _m(
        "reencode-check-dropped",
        "    if r.abi() != b {",
        "    if false {",
        "lean_wire",
        "abi_that_does_not_reencode_is_bad_request",
    ),
    _m(
        "duplicate-key-last-wins",
        "                    if m.contains_key(&k) {",
        "                    if false {",
        "lean_wire",
        "strict_json_duplicate_key",
    ),
    _m(
        "leading-zero-accepted",
        """ && (s == "0" || !s.starts_with('0'))""",
        "",
        "lean_wire",
        "strict_json_decimal_string",
    ),
    _m(
        "inactive-field-ignored",
        "    let auth = auth.filter(|_| auths.iter().all(Option::is_none));\n",
        "",
        "lean_wire",
        "strict_json_inactive_field",
    ),
    _m(
        "uasig-slots-unbounded",
        "slots <= SLOTS && ",
        "",
        "lean_bounds",
        "largest_uasig_accepted_one_byte_over_refused",
    ),
]
