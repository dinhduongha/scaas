# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Task 21: the kept proof of a pool link (VS-0027). Task 22 reverses the option: its four rows on the option that is off by default, on
a full store that keeps no new item (two) and on an item's age are gone with the code they changed, and the fetch's row is list 22's."""


def _m(name, path, old, new, test):
    return (name, [(f"{SVC}/src/{path}", old, new)], svc("lean_link_store", test), test)


TASKS["21"] = [
    _m(
        "item-kept-for-a-refused-request",
        "checks.rs",
        "if ok {\n            if outcome.held().is_none() {\n                self.kept.proof(r);",
        "if ok || true {\n            if outcome.held().is_none() {\n                self.kept.proof(r);",
        "refused_link_another_entry_and_the_switch_off_serve_none",
    ),
]
