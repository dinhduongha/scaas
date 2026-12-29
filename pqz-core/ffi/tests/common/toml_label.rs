// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! cx A-9: a set.toml's top-level string key read by TOML's syntax, not by its spelling: shared by pqz-vectors
//! (`#[path]`) and the integration tests (`common`), the two readers of n2304-kmax4096's `pqzl_id` (the foreign id).

/// The value of the top-level `key = "…"` (or `'…'`) of `toml`: whitespace around `=`, a quoted key and a trailing
/// comment as TOML allows; a table header ends the top level. `None` if absent; a panic on a form this reader does not
/// take (an escape, a duplicate key, text after the value), never a wrong value.
pub fn top_level_string(toml: &str, key: &str) -> Option<String> {
    let mut found = None;
    for line in toml.lines() {
        let l = line.trim_start();
        if l.starts_with('[') {
            break;
        }
        let rest = [key.to_string(), format!("\"{key}\""), format!("'{key}'")]
            .iter()
            .find_map(|k| l.strip_prefix(k.as_str()).map(str::trim_start))
            .and_then(|r| r.strip_prefix('='))
            .map(str::trim_start);
        let Some(rest) = rest else { continue };
        let q = rest
            .chars()
            .next()
            .filter(|c| *c == '"' || *c == '\'')
            .unwrap_or_else(|| panic!("{key}: not a string"));
        let body = &rest[1..];
        let end = body
            .find(q)
            .unwrap_or_else(|| panic!("{key}: unterminated string"));
        assert!(
            q == '\'' || !body[..end].contains('\\'),
            "{key}: an escape (not taken here)"
        );
        let after = body[end + 1..].trim_start();
        assert!(
            after.is_empty() || after.starts_with('#'),
            "{key}: text after the value"
        );
        assert!(found.is_none(), "{key}: a duplicate key");
        found = Some(body[..end].to_string());
    }
    found
}

#[cfg(test)]
mod t {
    use super::top_level_string as get;

    #[test]
    fn toml_label_is_read_by_syntax() {
        let want = Some("scaas/pqz/x/v7".to_string());
        for src in [
            "pqzl_id = \"scaas/pqz/x/v7\"",
            "pqzl_id=\"scaas/pqz/x/v7\"",
            "  pqzl_id\t =  \"scaas/pqz/x/v7\"   # a comment",
            "\"pqzl_id\" = \"scaas/pqz/x/v7\"",
            "pqzl_id = 'scaas/pqz/x/v7'",
            "n = 1\npqzl_id = \"scaas/pqz/x/v7\"\n[t]\npqzl_id = \"other\"",
        ] {
            assert_eq!(get(src, "pqzl_id"), want, "{src}");
        }
        assert_eq!(get("[t]\npqzl_id = \"inner\"", "pqzl_id"), None);
        assert_eq!(get("pqzl_split_id = \"s\"", "pqzl_id"), None);
        let real = include_str!("../../../params/sets/n2304-kmax4096/set.toml");
        assert!(get(real, "pqzl_id")
            .unwrap()
            .starts_with("scaas/pqz/lnp22/"));
    }
}
