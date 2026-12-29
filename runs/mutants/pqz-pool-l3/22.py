# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
# Task 22 (PQP-0115, PQP-0112, PQP-0114): the command door's guards, each killed by its named test alone (feature vectors).
_C22 = f"{UA}/src/facade/pqz_pool/cmd.rs"


def _t22(name, sets=""):
    return ua_test(f"{sets}--features vectors --test pqz_pool_surface -- --exact {name}")


TASKS["22"] = [
    (
        "door-allows-ask-field",
        [(_C22, 'c("poolLabel", FREE, 0, &["token", "depositNo"])', 'c("poolLabel", FREE, 0, &["token", "depositNo", "ask"])')],
        _t22("pool::secret_field_refused_at_any_depth"),
        "poolLabel ask",
    ),
    (
        "door-proves-on-full-handle",
        [(_C22, "        .find(|c| c.name == cmd && c.doors & door != 0)\n", "        .find(|c| c.name == cmd && (c.doors & door != 0 || door == FULL))\n")],
        _t22("pool::view_handle_commands_refused_at_the_door"),
        "on door 4",
    ),
    (
        "door-takes-any-handle",
        [(_C22, "    if h.given() & !c.keys != 0 {\n", "    if h.given() & !c.keys == 255 {\n")],
        _t22("pool::each_command_with_its_handle_class"),
        "with 1",
    ),
    (
        "route-missing-from-the-table",
        [(f"{UA}/src/facade/pqz_pool/relayed.rs", "const ENVELOPE: &str = ", "pub fn sign_unlisted() {}\nconst ENVELOPE: &str = ")],
        _t22("signing_routes_table_is_complete"),
        "sign_unlisted",
    ),
    (
        "door-handle-class-unchecked",
        [("clients/ua-c/src/lib.rs", "(&(p as usize))) == Some(&TypeId::of::<T>())\n", "(&(p as usize))).is_some()\n")],
        "cd clients/ua-c && CARGO_INCREMENTAL=0 ../../scripts/capped cargo test --locked --offline --lib"
        " handle_class_told_before_typed_access",
        "error: test failed",  # an assertion, or the wrong type's read ends the process
    ),
]
