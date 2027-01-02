use super::*;

/// An entry whose wrapped form, as the compact JSON text passed to `claude`, has exactly
/// `wrapped_len` bytes. The wrapped form is the step 6 entry of `INSTALL.md:146-155`.
fn entry_with_wrapped_len(wrapped_len: usize) -> Value {
    let wrapped_with_no_pad = json!({
        "command": BIN,
        "args": ["proxy", "--audit-log", AUDIT, "--", "/usr/bin/tool"],
        "env": {"PAD": ""},
    });
    let fixed = serde_json::to_string(&wrapped_with_no_pad)
        .expect("serialize the wrapped entry")
        .len();
    json!({"command": "/usr/bin/tool", "env": {"PAD": "p".repeat(wrapped_len - fixed)}})
}

#[test]
fn each_claude_code_blocker_removes_the_checkbox_with_its_reason() {
    let clean = json!({"command": "/usr/bin/tool", "args": ["--port", "5432"]});
    let rows: [(&str, &str, Value, &Lookup, bool); 7] = [
        ("an empty name", "", clean.clone(), &login_lookup, false),
        (
            "a name that starts with -",
            "-db",
            clean.clone(),
            &login_lookup,
            false,
        ),
        (
            "no claude on the PATH",
            "db",
            clean.clone(),
            &no_claude_lookup,
            false,
        ),
        (
            "a wrapped text of 65,536 bytes",
            "db",
            entry_with_wrapped_len(65_536),
            &login_lookup,
            true,
        ),
        (
            "a wrapped text of 65,537 bytes",
            "db",
            entry_with_wrapped_len(65_537),
            &login_lookup,
            false,
        ),
        (
            "an original text over 65,536 bytes",
            "db",
            json!({"command": "/usr/bin/tool", "env": {"PAD": "p".repeat(65_600)}}),
            &login_lookup,
            false,
        ),
        (
            "a row that passes every check",
            "db",
            clean,
            &login_lookup,
            true,
        ),
    ];
    for (label, name, entry, lookup, selectable) in rows {
        assert_eq!(
            claude_code_blocker(name, &entry, BIN, AUDIT, lookup).is_none(),
            selectable,
            "{label}: selectable"
        );
    }
    assert_eq!(
        claude_code_blocker(
            "db",
            &entry_with_wrapped_len(65_537),
            BIN,
            AUDIT,
            &login_lookup
        )
        .map(|blocker| blocker.to_string()),
        Some("The entry is over 64 KiB, too long for the app to pass to claude.".to_string()),
        "the reason of an entry over the cap"
    );
}

#[test]
fn an_entry_holds_another_when_it_has_each_key_with_an_equal_value() {
    let expected = json!({
        "command": BIN,
        "args": ["proxy", "--", "/usr/bin/tool"],
        "env": {"TOKEN": "tok-12345678"},
        "cwd": "/srv/db",
    });
    let rows = [
        ("an equal entry holds", expected.clone(), Ok(())),
        (
            "a stored entry with one more key holds",
            json!({
                "command": BIN,
                "args": ["proxy", "--", "/usr/bin/tool"],
                "env": {"TOKEN": "tok-12345678"},
                "cwd": "/srv/db",
                "type": "stdio",
            }),
            Ok(()),
        ),
        (
            "a missing key fails and names the key",
            json!({
                "command": BIN,
                "args": ["proxy", "--", "/usr/bin/tool"],
                "env": {"TOKEN": "tok-12345678"},
            }),
            Err(vec!["cwd".to_string()]),
        ),
        (
            "a changed env value fails and names env with no value",
            json!({
                "command": BIN,
                "args": ["proxy", "--", "/usr/bin/tool"],
                "env": {"TOKEN": "tok-other-999"},
                "cwd": "/srv/db",
            }),
            Err(vec!["env".to_string()]),
        ),
    ];
    for (label, stored, result) in rows {
        assert_eq!(holds(&stored, &expected), result, "{label}");
    }
}

/// A distinctive three-line `env` value. The filler, the tail line, and `[hidden]` share no
/// byte with it but the line end, and no shown line can hold a line end.
const MULTI_LINE_VALUE: &str = "QWXZ#1@9\nKVJY$2%8\nPQRU&3*7";
const FILLER_LINE: &str = "abcdefghijklmnopqrs\n";
const TAIL_LINE: &str = "\nthe last line";

/// One output per offset from 0 to 300: filler, then the value, with or without a line after.
fn offset_cases() -> Vec<(String, Vec<u8>)> {
    let filler = FILLER_LINE.repeat(16);
    let mut cases = Vec::new();
    for offset in 0..=300 {
        for tail in ["", TAIL_LINE] {
            let output = format!("{}{MULTI_LINE_VALUE}{tail}", &filler[..offset]);
            let label = format!("offset {offset}, tail {:?}", !tail.is_empty());
            cases.push((label, output.into_bytes()));
        }
    }
    cases
}

fn four_byte_parts(value: &str) -> Vec<Vec<u8>> {
    value.as_bytes().windows(4).map(<[u8]>::to_vec).collect()
}

fn holds_part(shown: &str, part: &[u8]) -> bool {
    shown
        .as_bytes()
        .windows(part.len())
        .any(|window| window == part)
}

#[test]
fn shown_child_output_never_holds_a_hidden_value() {
    let forms =
        hidden_forms(&json!({"command": "/usr/bin/tool", "env": {"KEY": MULTI_LINE_VALUE}}));
    let parts = four_byte_parts(MULTI_LINE_VALUE);
    for (label, output) in offset_cases() {
        let shown = shown_line(&output, &forms).unwrap_or_default();
        assert!(
            parts.iter().all(|part| !holds_part(&shown, part)),
            "{label}: the shown line {shown:?} holds a 4-byte part of the value"
        );
    }

    let rows: [(&str, Value, &[u8], Option<&str>); 6] = [
        (
            "overlapping values secret123 and 123456 give one [hidden] and no 456",
            json!({"command": "/usr/bin/tool", "env": {"A": "secret123", "B": "123456"}}),
            b"secret123456\n",
            Some("[hidden]"),
        ),
        (
            "a replacement that completes a form gives the fixed text",
            json!({"command": "/usr/bin/tool", "env": {"A": "abcd", "B": "den]zz"}}),
            b"abcdzz\n",
            Some(HIDDEN_LINE),
        ),
        (
            "a value with a quote and a line end, printed JSON-escaped, is hidden",
            json!({"command": "/usr/bin/tool", "env": {"A": "tok\"en\nline2x"}}),
            br#"error: {"env":{"A":"tok\"en\nline2x"}}
"#,
            Some(r#"error: {"env":{"A":"[hidden]"}}"#),
        ),
        (
            "an args token of 3 bytes shows",
            json!({"command": "/usr/bin/tool", "args": ["abc", "tokenvalue"]}),
            b"failed at abc\n",
            Some("failed at abc"),
        ),
        (
            "an args token of 4 bytes or more is hidden",
            json!({"command": "/usr/bin/tool", "args": ["abc", "tokenvalue"]}),
            b"failed at abc with tokenvalue\n",
            Some("failed at abc with [hidden]"),
        ),
        (
            "a 1-byte env value is hidden",
            json!({"command": "/usr/bin/tool", "env": {"K": "Z"}}),
            b"Z failed\n",
            Some("[hidden] failed"),
        ),
    ];
    for (label, entry, output, expected) in rows {
        assert_eq!(
            shown_line(output, &hidden_forms(&entry)).as_deref(),
            expected,
            "{label}"
        );
    }
}
