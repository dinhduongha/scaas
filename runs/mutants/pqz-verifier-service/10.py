# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 10: the store interface, its two adapters and a reader's bounds (VS-0036)."""

_V = "clients/scaas-rpc/src/verify.rs"
_S = "clients/scaas-rpc/src/verify_store.rs"


def _m(name, old, new, test, path=_S):
    run = cargo("clients/scaas-rpc", f"--features verify-dir --test verify_store {test}")
    return (name, [(path, old, new)], run, test)


TASKS["10"] = [
    _m(
        "collection-materialised-whole",
        "    use futures::StreamExt;\n    while let Some(chunk) = reply.next().await {\n        if !rows.push(&chunk?, take) {",
        "    use futures::StreamExt;\n    let mut all = vec![];\n    while let Some(chunk) = reply.next().await {\n"
        "        all.extend(chunk?);\n    }\n    for chunk in [all] {\n        if !rows.push(&chunk, take) {",
        "a_reply_is_never_held_whole",
        _V,
    ),
    _m(
        "expired-row-listed",
        "        s.requests.retain(|_, r| r.0 > now);\n",
        "",
        "expired_row_refused_never_listed_never_returned",
    ),
    _m(
        "expired-file-listed",
        "                if kept <= now {\n",
        "                if kept <= now && name.is_none() {\n",
        "expired_row_refused_never_listed_never_returned",
    ),
    _m(
        "put-result-overwrites",
        "            if !there {\n",
        "            if !matches!(self.access, Access::Open) {\n                rows.clear();\n            }\n"
        "            if !there || rows.is_empty() {\n",
        "put_result_is_create_if_absent",
    ),
    _m(
        "whitespace-not-counted",
        "            let Some(left) = self.budget.checked_sub(1) else {",
        "            if b.is_ascii_whitespace() && self.held.is_empty() {\n                continue;\n            }\n"
        "            let Some(left) = self.budget.checked_sub(1) else {",
        "leading_whitespace_past_the_reply_bound_refused_before_any_element",
        _V,
    ),
    _m(
        "content-type-dropped",
        "            Ok(row.map(|(b, as_)| (whole(b), as_)))\n",
        "            Ok(row.map(|(b, _)| (whole(b), Encoding::Json)))\n",
        "bytes_and_content_type_kept",
    ),
    _m(
        "delete-accepted-without-the-credential",
        "            self.may(s.requests.get(row_id).map(|r| &r.1))?;\n",
        "",
        "delete_request_without_the_credential_refused",
    ),
    _m(
        "result-put-accepted-without-the-credential",
        "            self.may(Some(&writer))?;\n",
        "",
        "put_result_without_the_credential_refused",
    ),
    _m(
        "result-deleted-without-the-credential",
        "            self.may(Some(writer))?;\n",
        "",
        "delete_result_without_the_credential_refused",
    ),
    _m(
        "put-request-asks-a-credential",
        "            let kept = (until, verifier, (row.to_vec(), as_));\n",
        "            self.may(None)?;\n            let kept = (until, verifier, (row.to_vec(), as_));\n",
        "put_request_by_a_stranger_accepted",
    ),
    _m(
        "window-not-checked",
        " && until <= now.saturating_add(self.request_max_secs)",
        "",
        "request_row_a_year_ahead_refused_at_put",
    ),
    _m(
        "row-parsed-before-its-bound",
        "    if row.len() > max {\n        return Err(FailureKind::AnswerTooLarge);\n    }\n    if encoding(row) != as_ {",
        "    if as_ == Encoding::Json && serde_json::from_slice::<serde_json::Value>(row).is_err() {\n"
        "        return Err(FailureKind::AnswerMalformed);\n    }\n"
        "    if row.len() > max {\n        return Err(FailureKind::AnswerTooLarge);\n    }\n    if encoding(row) != as_ {",
        "row_over_its_bound_refused_before_parsing",
    ),
    _m(
        "row-id-not-checked",
        "    if scaas_ua::keccak256(&row) != *row_id {",
        "    if false {",
        "a_row_of_another_id_is_refused",
        _V,
    ),
    _m(
        "abi-row-left-out-of-a-reply",
        "                Some(rows) => array(rows.iter().map(|(_, r)| element(&r.0, r.1)).collect()),\n",
        "                Some(rows) => {\n                    let json = rows.iter().filter(|r| r.1 .1 == Encoding::Json);\n"
        "                    array(json.map(|(_, r)| element(&r.0, r.1)).collect())\n                }\n",
        "rows_of_both_encodings_come_back_in_one_reply",
    ),
]
