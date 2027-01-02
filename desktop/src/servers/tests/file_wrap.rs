use super::*;

#[test]
fn a_json_row_wraps_once_or_leaves_its_file_as_found() {
    // A wrap of a 0644 file.
    let sb = sandbox();
    let cursor = sb.put(CURSOR, CURSOR_TEXT);
    set_mode(&cursor, 0o644);
    let first = file_state(&cursor);
    let backup = sb.home.join(".cursor/mcp.json.bak-guardrail");
    let report = wrap_request(
        &Mutex::new(()),
        &sb.env(),
        &[server(ClientId::Cursor, "files")],
        SECS,
    );
    assert_eq!(
        outcomes(&report),
        vec![Outcome::Wrapped],
        "a wrap: {report:?}"
    );
    assert_eq!(
        fs::read_to_string(&cursor).ok(),
        Some(wrapped_cursor_text(&sb)),
        "a wrap: the file holds the step 6 entry, every other byte as it was"
    );
    assert_eq!(
        fs::read(&backup).ok(),
        Some(first.bytes.clone()),
        "a wrap: .bak-guardrail holds the first read"
    );
    assert_eq!(mode_of(&backup), 0o644, "a wrap: the backup keeps the mode");
    assert_eq!(
        gid_of(&backup),
        first.gid,
        "a wrap: the backup keeps the group"
    );
    assert_eq!(mode_of(&cursor), 0o644, "a wrap: the file keeps its mode");
    assert_eq!(
        gid_of(&cursor),
        first.gid,
        "a wrap: the file keeps its group"
    );
    assert_eq!(
        names_in(&sb.home.join(".cursor")),
        vec!["mcp.json".to_string(), "mcp.json.bak-guardrail".to_string()],
        "a wrap: no kept copy and no temp file stay"
    );
    let message = messages(&report);
    assert!(
        message.contains(&backup.display().to_string())
            && message.contains("Quit and reopen Cursor"),
        "a wrap: the message names the backup and the restart step: {message}"
    );

    // A 0600 file, and a temp file from the helper before its first byte.
    let sb = sandbox();
    let cursor = sb.put(CURSOR, CURSOR_TEXT);
    set_mode(&cursor, 0o600);
    let report = wrap_request(
        &Mutex::new(()),
        &sb.env(),
        &[server(ClientId::Cursor, "files")],
        SECS,
    );
    assert_eq!(
        outcomes(&report),
        vec![Outcome::Wrapped],
        "0600: {report:?}"
    );
    assert_eq!(mode_of(&cursor), 0o600, "0600: the result keeps mode 0600");
    assert_eq!(
        mode_of(&sb.home.join(".cursor/mcp.json.bak-guardrail")),
        0o600,
        "0600: the backup keeps mode 0600"
    );
    let probe = sb.home.join(".cursor/probe.tmp");
    let opened = open_temp(&probe, gid_of(&cursor))
        .and_then(|file| file.metadata())
        .map(|metadata| (metadata.mode() & 0o7777, metadata.len()))
        .map_err(|error| error.to_string());
    assert_eq!(
        opened,
        Ok((0o600, 0)),
        "a temp file from the helper has mode 0600 before its first byte"
    );

    // A 0640 file with another group of the test user.
    let sb = sandbox();
    let cursor = sb.put(CURSOR, CURSOR_TEXT);
    match other_group_of_user(new_file_group(&sb.home.join(".cursor"))) {
        None => eprintln!("skip the other-group case: the test user has one group"),
        Some(group) => {
            std::os::unix::fs::chown(&cursor, None, Some(group))
                .expect("give the file another group of the test user");
            set_mode(&cursor, 0o640);
            let report = wrap_request(
                &Mutex::new(()),
                &sb.env(),
                &[server(ClientId::Cursor, "files")],
                SECS,
            );
            let backup = sb.home.join(".cursor/mcp.json.bak-guardrail");
            assert_eq!(
                outcomes(&report),
                vec![Outcome::Wrapped],
                "0640: {report:?}"
            );
            assert_eq!(
                (gid_of(&cursor), mode_of(&cursor)),
                (group, 0o640),
                "0640: the result keeps the group and the mode"
            );
            assert_eq!(
                (gid_of(&backup), mode_of(&backup)),
                (group, 0o640),
                "0640: the backup keeps the group and the mode"
            );
        }
    }

    // A group that the test user is not in.
    if runs_as_root() {
        eprintln!("skip the foreign-group case: root can set any group");
    } else {
        let sb = sandbox();
        let cursor = sb.put(CURSOR, CURSOR_TEXT);
        set_mode(&cursor, 0o600);
        let mut first = file_state(&cursor);
        first.gid = group_user_is_not_in();
        let setup = RowSetup::new(&sb, server(ClientId::Cursor, "files"));
        let mut kept = None;
        let end = wrap_row_from(&setup.inputs(), first, &mut kept);
        assert_eq!(end.outcome, Outcome::Failed, "a foreign group: {end:?}");
        assert!(
            !end.unrecovered,
            "a foreign group: the row fails before its change"
        );
        assert!(
            end.message.contains("cannot give the new file the group"),
            "a foreign group: the message says why: {}",
            end.message
        );
        assert_eq!(
            fs::read_to_string(&cursor).ok().as_deref(),
            Some(CURSOR_TEXT),
            "a foreign group: the file does not change"
        );
        assert!(
            no_temp_or_kept_copy(&sb.home.join(".cursor")),
            "a foreign group: no temp file stays: {:?}",
            names_in(&sb.home.join(".cursor"))
        );
    }

    // A client file that is a symlink.
    let sb = sandbox();
    let target = sb.root.join("dots/cursor.json");
    fs::create_dir_all(target.parent().expect("the dots folder")).expect("create dots");
    fs::write(&target, CURSOR_TEXT).expect("write the link target");
    fs::create_dir_all(sb.home.join(".cursor")).expect("create the Cursor folder");
    let cursor = sb.home.join(CURSOR);
    symlink(&target, &cursor).expect("link the Cursor file");
    let report = wrap_request(
        &Mutex::new(()),
        &sb.env(),
        &[server(ClientId::Cursor, "files")],
        SECS,
    );
    assert_eq!(
        outcomes(&report),
        vec![Outcome::Wrapped],
        "a symlink: {report:?}"
    );
    assert!(
        fs::symlink_metadata(&cursor).is_ok_and(|metadata| metadata.file_type().is_symlink()),
        "a symlink: the link stays"
    );
    assert_eq!(
        fs::read_to_string(&target).ok(),
        Some(wrapped_cursor_text(&sb)),
        "a symlink: the target holds the new text"
    );

    // A client file that is ~/.claude.json through a symlink or a hard link.
    let links: [(&str, Link); 2] = [
        ("a symlink", |claude, cursor| {
            symlink(claude, cursor).expect("link the Cursor file to ~/.claude.json")
        }),
        ("a hard link", |claude, cursor| {
            fs::hard_link(claude, cursor).expect("hard link the Cursor file to ~/.claude.json")
        }),
    ];
    for (label, link) in links {
        let sb = sandbox();
        let claude_text = r#"{"mcpServers": {"files": {"command": "npx"}}}"#;
        let claude = sb.put(".claude.json", claude_text);
        fs::create_dir_all(sb.home.join(".cursor")).expect("create the Cursor folder");
        link(&claude, &sb.home.join(CURSOR));
        let report = wrap_request(
            &Mutex::new(()),
            &sb.env(),
            &[server(ClientId::Cursor, "files")],
            SECS,
        );
        assert_eq!(
            outcomes(&report),
            vec![Outcome::Failed],
            "~/.claude.json through {label}: {report:?}"
        );
        assert_eq!(
            fs::read_to_string(&claude).ok().as_deref(),
            Some(claude_text),
            "~/.claude.json through {label}: no write"
        );
        assert_eq!(
            names_in(&sb.home.join(".cursor")),
            vec!["mcp.json".to_string()],
            "~/.claude.json through {label}: no backup, no kept copy, no temp file"
        );
    }

    super::file_wrap_errors::check_failures_and_readback();
}

#[test]
fn a_codex_row_wraps_through_the_file_write() {
    let sb = sandbox();
    let codex = sb.put(
        ".codex/config.toml",
        "[mcp_servers.files]\ncommand = \"npx\"\nargs = [\"-y\", \"@scope/files\"]\n",
    );
    set_mode(&codex, 0o600);
    let view = scan(&sb.env());
    assert_eq!(
        selectable(&view),
        vec![("files".to_string(), true)],
        "a wrappable Codex row is selectable once the binary and the audit log pass"
    );
    let report = wrap_request(
        &Mutex::new(()),
        &sb.env(),
        &[server(ClientId::Codex, "files")],
        SECS,
    );
    let expected = format!(
        "[mcp_servers.files]\ncommand = \"{bin}\"\nargs = [\"proxy\", \"--audit-log\", \"{audit}\", \"--\", \"{npx}\", \"-y\", \"@scope/files\"]\n",
        bin = sb.bin_text(),
        audit = sb.audit_text(),
        npx = sb.npx_text(),
    );
    assert_eq!(
        outcomes(&report),
        vec![Outcome::Wrapped],
        "a Codex wrap: {report:?}"
    );
    assert_eq!(
        fs::read_to_string(&codex).ok(),
        Some(expected),
        "a Codex wrap: the table holds the step 6 entry"
    );
    assert_eq!(
        mode_of(&codex),
        0o600,
        "a Codex wrap: the file keeps mode 0600"
    );
    assert_eq!(
        names_in(&sb.home.join(".codex")),
        vec![
            "config.toml".to_string(),
            "config.toml.bak-guardrail".to_string()
        ],
        "a Codex wrap: a backup, and no kept copy or temp file"
    );
}
