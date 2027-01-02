use super::*;

pub(super) fn check_failures_and_readback() {
    // A first read that differs from the file in bytes, mode, owner, or group.
    let changes: [(&str, Change); 4] = [
        ("bytes", |first| {
            first.bytes.push(b' ');
            true
        }),
        ("mode", |first| {
            first.mode = 0o644;
            true
        }),
        ("owner", |first| {
            first.uid += 1;
            true
        }),
        ("group", |first| match other_group_of_user(first.gid) {
            Some(group) => {
                first.gid = group;
                true
            }
            None => false,
        }),
    ];
    for (label, change) in changes {
        let sb = sandbox();
        let cursor = sb.put(CURSOR, CURSOR_TEXT);
        set_mode(&cursor, 0o600);
        let mut first = file_state(&cursor);
        if !change(&mut first) {
            eprintln!("skip the {label} change: the test user has one group");
            continue;
        }
        let setup = RowSetup::new(&sb, server(ClientId::Cursor, "files"));
        let mut kept = None;
        let end = wrap_row_from(&setup.inputs(), first, &mut kept);
        assert_eq!(end.outcome, Outcome::Failed, "a changed {label}: {end:?}");
        assert!(
            end.message.contains(CHANGED),
            "a changed {label}: the message: {}",
            end.message
        );
        assert_eq!(
            fs::read_to_string(&cursor).ok().as_deref(),
            Some(CURSOR_TEXT),
            "a changed {label}: the file keeps its bytes"
        );
        assert_eq!(
            mode_of(&cursor),
            0o600,
            "a changed {label}: the file keeps its mode"
        );
        assert!(
            no_temp_or_kept_copy(&sb.home.join(".cursor")),
            "a changed {label}: no temp file or kept copy stays: {:?}",
            names_in(&sb.home.join(".cursor"))
        );
    }

    // A temp name that exists.
    let sb = sandbox();
    let cursor = sb.put(CURSOR, CURSOR_TEXT);
    let real = fs::canonicalize(&cursor).expect("resolve the Cursor file");
    let temp = PathBuf::from(format!("{}.{}.tmp", real.display(), std::process::id()));
    fs::write(&temp, "another program's file").expect("write the temp name");
    let report = wrap_request(
        &Mutex::new(()),
        &sb.env(),
        &[server(ClientId::Cursor, "files")],
        SECS,
    );
    assert_eq!(
        outcomes(&report),
        vec![Outcome::Failed],
        "a temp name that exists"
    );
    assert_eq!(
        fs::read_to_string(&cursor).ok().as_deref(),
        Some(CURSOR_TEXT),
        "a temp name that exists: the file does not change"
    );
    assert_eq!(
        fs::read_to_string(&temp).ok().as_deref(),
        Some("another program's file"),
        "a temp name that exists: that name does not change"
    );

    // A kept copy name that exists.
    let sb = sandbox();
    let cursor = sb.put(CURSOR, CURSOR_TEXT);
    let kept = sb.kept_copy(CURSOR);
    fs::write(&kept, "an older kept copy").expect("write the kept copy name");
    let report = wrap_request(
        &Mutex::new(()),
        &sb.env(),
        &[server(ClientId::Cursor, "files")],
        SECS,
    );
    assert_eq!(
        outcomes(&report),
        vec![Outcome::Failed],
        "a kept copy name that exists"
    );
    assert_eq!(
        fs::read_to_string(&cursor).ok().as_deref(),
        Some(CURSOR_TEXT),
        "a kept copy name that exists: the file does not change"
    );
    assert_eq!(
        fs::read_to_string(&kept).ok().as_deref(),
        Some("an older kept copy"),
        "a kept copy name that exists: that copy does not change"
    );

    // A backup write that fails.
    let sb = sandbox();
    let cursor = sb.put(CURSOR, CURSOR_TEXT);
    sb.put(
        ".cursor/mcp.json.bak-guardrail/keep",
        "a folder at the backup name",
    );
    let report = wrap_request(
        &Mutex::new(()),
        &sb.env(),
        &[server(ClientId::Cursor, "files")],
        SECS,
    );
    assert_eq!(
        outcomes(&report),
        vec![Outcome::Failed],
        "a failed backup write"
    );
    assert_eq!(
        fs::read_to_string(&cursor).ok().as_deref(),
        Some(CURSOR_TEXT),
        "a failed backup write: the file does not change"
    );

    // A readback that equals the first read.
    let sb = sandbox();
    let cursor = sb.put(CURSOR, CURSOR_TEXT);
    set_mode(&cursor, 0o600);
    let first = file_state(&cursor);
    let kept = sb.kept_copy(CURSOR);
    fs::write(&kept, CURSOR_TEXT).expect("write the kept copy");
    set_mode(&kept, 0o600);
    let setup = RowSetup::new(&sb, server(ClientId::Cursor, "files"));
    let new_text = wrapped_cursor_text(&sb);
    let end = end_file_row(
        &setup.inputs(),
        new_text.as_bytes(),
        &first,
        Some(&first.bytes),
        &kept,
    );
    assert_eq!(
        (end.outcome, end.unrecovered),
        (Outcome::Failed, false),
        "a readback of the first read: failed and confirmed: {end:?}"
    );
    assert!(
        !kept.exists(),
        "a readback of the first read: the kept copy is gone"
    );

    // A readback that matches neither text.
    let sb = sandbox();
    let cursor = sb.put(CURSOR, CURSOR_TEXT);
    let first = file_state(&cursor);
    let other = r#"{"mcpServers": {"files": {"command": "npx"}, "added": {"command": "uvx"}}}"#;
    fs::write(&cursor, other).expect("write another program's text");
    let kept = sb.kept_copy(CURSOR);
    fs::write(&kept, CURSOR_TEXT).expect("write the kept copy");
    set_mode(&kept, 0o600);
    let setup = RowSetup::new(&sb, server(ClientId::Cursor, "files"));
    let new_text = wrapped_cursor_text(&sb);
    let end = end_file_row(
        &setup.inputs(),
        new_text.as_bytes(),
        &first,
        Some(other.as_bytes()),
        &kept,
    );
    assert_eq!(
        (end.outcome, end.unrecovered),
        (Outcome::Failed, true),
        "a readback of other bytes: unrecovered: {end:?}"
    );
    assert_eq!(
        (kept.exists(), mode_of(&kept)),
        (true, 0o600),
        "a readback of other bytes: the kept copy stays with mode 0600"
    );
    assert!(
        end.message.contains(&kept.display().to_string()),
        "a readback of other bytes: the message names the kept copy: {}",
        end.message
    );
    assert_eq!(
        fs::read_to_string(&cursor).ok().as_deref(),
        Some(other),
        "a readback of other bytes: the app makes no second write"
    );

    // An entry that is gone, now already wrapped, or now remote.
    let skips = [
        (
            "gone",
            r#"{"mcpServers": {"other": {"command": "npx"}}}"#,
            "no longer in",
        ),
        (
            "already wrapped",
            r#"{"mcpServers": {"files": {"command": "/x/mcp-guardrail-proxy", "args": ["proxy", "--", "npx"]}}}"#,
            "already wrapped",
        ),
        (
            "remote",
            r#"{"mcpServers": {"files": {"url": "https://mcp.example.com"}}}"#,
            "remote",
        ),
    ];
    for (label, text, message_has) in skips {
        let sb = sandbox();
        let cursor = sb.put(CURSOR, text);
        let report = wrap_request(
            &Mutex::new(()),
            &sb.env(),
            &[server(ClientId::Cursor, "files")],
            SECS,
        );
        assert_eq!(
            outcomes(&report),
            vec![Outcome::Skipped],
            "{label}: {report:?}"
        );
        assert!(
            messages(&report).contains(message_has),
            "{label}: the message says why: {}",
            messages(&report)
        );
        assert_eq!(
            fs::read_to_string(&cursor).ok().as_deref(),
            Some(text),
            "{label}: the file does not change"
        );
    }
    let sb = sandbox();
    let cursor = sb.put(CURSOR, r#"{"mcpServers": {"other": {"command": "npx"}}}"#);
    let report = wrap_request(
        &Mutex::new(()),
        &sb.env(),
        &[server(ClientId::Cursor, "files")],
        SECS,
    );
    assert!(
        messages(&report).contains(&cursor.display().to_string()),
        "gone: the message names the file: {}",
        messages(&report)
    );

    // Two rows of one file in the same second.
    let sb = sandbox();
    sb.put(
        CURSOR,
        r#"{"mcpServers": {"files": {"command": "npx"}, "docs": {"command": "npx", "args": ["docs"]}}}"#,
    );
    let report = wrap_request(
        &Mutex::new(()),
        &sb.env(),
        &[
            server(ClientId::Cursor, "files"),
            server(ClientId::Cursor, "docs"),
        ],
        SECS,
    );
    assert_eq!(
        outcomes(&report),
        vec![Outcome::Wrapped, Outcome::Wrapped],
        "two rows of one file in the same second: {report:?}"
    );
    assert_eq!(
        scan(&sb.env()).wrapped,
        2,
        "two rows of one file: both wrapped"
    );
}
