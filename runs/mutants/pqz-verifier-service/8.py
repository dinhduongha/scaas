# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 8: the direct routes (VS-0020 to VS-0024)."""

_H = f"{SVC}/src/http.rs"
_C = f"{SVC}/src/checks.rs"


def _m(name, old, new, test, path=_H):
    return (name, [(path, old, new)], svc("lean_routes", test), test)


TASKS["8"] = [
    _m(
        "pending-answered-in-abi",
        "None => (StatusCode::ACCEPTED, Json(lean::pending())).into_response(),",
        "None => (StatusCode::ACCEPTED, [(CONTENT_TYPE, r.encoding.content_type())], Vec::new()).into_response(),",
        "abi_request_pending_answers_json_final_answers_abi",
    ),
    _m(
        "step-4-refusal-recorded",
        "            Err(e) if !run.is_created() => return Err(e),\n",
        "            Err(e) if !run.is_created() => {\n"
        "                let _ = self.records.create(&r.id, encoding, r.expires_at).await;\n"
        "                let _ = self.finalise(r.id, encoding, &Outcome::refusal(e.error, &e.detail)).await;\n"
        "                return Err(e);\n"
        "            }\n",
        "refusal_at_step_4_kept_nowhere",
        _C,
    ),
    _m(
        "get-requires-the-subject",
        "    Path(id): Path<String>,\n) -> Result<Response, Refused> {\n",
        "    Path(id): Path<String>,\n    h: HeaderMap,\n) -> Result<Response, Refused> {\n"
        '    if !h.contains_key("x-subject") {\n'
        '        return Err(refuse("SUBJECT_MISMATCH", "").into());\n'
        "    }\n",
        "get_after_expires_at",
    ),
    _m(
        "final-refusal-as-an-http-error-on-the-new-route",
        "        Some(result) => ([(CONTENT_TYPE",
        '        Some(result) if result.windows(9).any(|w| w == b"\\"refusal\\"") => {\n'
        "            (StatusCode::UNPROCESSABLE_ENTITY, result).into_response()\n"
        "        }\n"
        "        Some(result) => ([(CONTENT_TYPE",
        "final_refusal_is_200_with_its_outcome_inside",
    ),
    _m(
        "sync-wait-unbounded",
        "tokio::time::timeout(app.sync_wait, work)",
        "tokio::time::timeout(Duration::from_secs(3_600), work)",
        "post_202_then_get_pending_then_ok",
    ),
    _m(
        "error-body-names-its-code-once",
        "        let body = lean::error_body(self.0.error, &self.0.detail);\n        (self.0.status(), json, body).into_response()\n",
        "        let _ = json;\n        self.0.into_response()\n",
        "refusal_at_step_4_kept_nowhere",
    ),
    _m(
        "place-freed-with-the-answer",
        "        let _slot = slot;\n",
        "        drop(slot);\n",
        "status_of_busy",
    ),
    _m(
        "kept-past-its-retention",
        "r.result.is_none() || r.until.saturating_add(keep) > now",
        "r.result.is_none() || r.until.saturating_add(keep) > now || keep > 0",
        "get_past_retention_is_404",
        _C,
    ),
]
