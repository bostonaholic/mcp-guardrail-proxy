use super::*;

#[test]
fn a_scan_lists_each_unwrapped_entry_under_home() {
    let sb = sandbox();
    let view = scan(&sb.env());
    assert!(view.rows.is_empty(), "no client file: no rows");
    assert_eq!(view.wrapped, 0, "no client file: the found-no-config state");
    assert_eq!(view.problem, None, "no client file: no problem");
    assert!(
        !view.notes.iter().any(|note| note == PLUGIN_NOTE),
        "no ~/.claude.json: no plugin note"
    );

    let sb = sandbox();
    sb.put(
        CURSOR,
        r#"{"mcpServers": {"a": {"command": "/x/mcp-guardrail-proxy", "args": ["proxy", "--", "npx"]}, "b": {"command": "mcp-guardrail-proxy", "args": ["proxy", "--audit-log", "/a.jsonl", "--", "uvx"]}}}"#,
    );
    sb.put(
        ".gemini/settings.json",
        r#"{"mcpServers": {"c": {"command": "/x/mcp-guardrail-proxy", "args": ["proxy", "--", "node"]}}}"#,
    );
    let view = scan(&sb.env());
    assert_eq!(view.wrapped, 3, "every entry wrapped: the count");
    assert!(view.rows.is_empty(), "every entry wrapped: no rows");
    assert_eq!(view.problem, None, "every entry wrapped: no problem");

    let sb = sandbox();
    let project = sb.root.join("project");
    fs::create_dir_all(&project).expect("create the project folder");
    let project_text = project.display().to_string();
    sb.put(
        ".claude.json",
        &json!({
            "mcpServers": {"cc-user": {"command": "npx"}},
            "projects": {project_text.clone(): {"mcpServers": {"cc-local": {"command": "npx"}}}},
        })
        .to_string(),
    );
    sb.put(
        ".codex/config.toml",
        "[mcp_servers.codex-srv]\ncommand = \"npx\"\n",
    );
    sb.put(
        "Library/Application Support/Claude/claude_desktop_config.json",
        r#"{"mcpServers": {"desktop-srv": {"command": "npx"}}}"#,
    );
    sb.put(
        CURSOR,
        r#"{"mcpServers": {"cursor-srv": {"command": "npx"}}}"#,
    );
    sb.put(
        "Library/Application Support/Code/User/mcp.json",
        r#"{"servers": {"vscode-srv": {"command": "npx"}}}"#,
    );
    sb.put(
        WINDSURF,
        r#"{"mcpServers": {"windsurf-srv": {"command": "npx"}}}"#,
    );
    sb.put(
        ".gemini/settings.json",
        r#"{"mcpServers": {"gemini-srv": {"command": "npx"}}}"#,
    );
    let view = scan(&sb.env());
    let file = |relative: &str| sb.home.join(relative).display().to_string();
    let row = |server: &str, client: &str, scope: &str, relative: &str| {
        (
            server.to_string(),
            client.to_string(),
            scope.to_string(),
            file(relative),
        )
    };
    let local_scope = format!("local: {project_text}");
    assert_eq!(
        listed_rows(&view),
        vec![
            row("cc-local", "Claude Code", &local_scope, ".claude.json"),
            row("cc-user", "Claude Code", "user", ".claude.json"),
            row("codex-srv", "Codex", "user", ".codex/config.toml"),
            row("cursor-srv", "Cursor", "user", CURSOR),
            row(
                "desktop-srv",
                "Claude Desktop",
                "user",
                "Library/Application Support/Claude/claude_desktop_config.json"
            ),
            row("gemini-srv", "Gemini CLI", "user", ".gemini/settings.json"),
            row(
                "vscode-srv",
                "VS Code",
                "user",
                "Library/Application Support/Code/User/mcp.json"
            ),
            row("windsurf-srv", "Windsurf", "user", WINDSURF),
        ],
        "one file for each client: client, scope, server, and file of each row"
    );
    assert_eq!(
        listed_ids(&view),
        vec![
            ServerId {
                client: ClientId::ClaudeCodeLocal,
                project: Some(project_text.clone()),
                name: "cc-local".to_string(),
            },
            server(ClientId::ClaudeCodeUser, "cc-user"),
            server(ClientId::Codex, "codex-srv"),
            server(ClientId::Cursor, "cursor-srv"),
            server(ClientId::ClaudeDesktop, "desktop-srv"),
            server(ClientId::GeminiCli, "gemini-srv"),
            server(ClientId::VsCode, "vscode-srv"),
            server(ClientId::Windsurf, "windsurf-srv"),
        ],
        "one file for each client: the id the page sends back"
    );
    assert!(
        view.notes.iter().any(|note| note == PLUGIN_NOTE),
        "~/.claude.json exists: the plugin note"
    );

    let unreadable: [(&str, Prepare); 3] = [
        ("a folder", |path| {
            fs::create_dir_all(path).expect("create a folder at the client path")
        }),
        ("a named pipe", mkfifo),
        ("a file that is not UTF-8", |path| {
            fs::write(path, b"{\"mcpServers\": {\"s\": {\"command\": \"\xff\"}}}")
                .expect("write bytes that are not UTF-8")
        }),
    ];
    for (label, prepare) in unreadable {
        let sb = sandbox();
        let cursor = sb.home.join(CURSOR);
        fs::create_dir_all(cursor.parent().expect("the Cursor folder"))
            .expect("create the Cursor folder");
        prepare(&cursor);
        let env = sb.env();
        let view = within(Duration::from_secs(30), move || scan(&env))
            .unwrap_or_else(|| panic!("{label}: the scan returns, with no block"));
        assert_eq!(
            statuses(&view),
            vec![(String::new(), Status::Unreadable)],
            "{label}: one unreadable row"
        );
        assert_eq!(
            view.rows.first().map(|row| row.file.clone()),
            Some(cursor.display().to_string()),
            "{label}: the row names the file"
        );
        assert!(
            view.rows
                .first()
                .and_then(|row| row.reason.as_deref())
                .is_some_and(|reason| !reason.is_empty()),
            "{label}: the row gives the cause"
        );
    }

    let sb = sandbox();
    let cursor = sb.put(CURSOR, r#"{"mcpServers": {"s": {"command": "npx"}}}"#);
    set_mode(&cursor, 0o000);
    if fs::read(&cursor).is_ok() {
        eprintln!("skip the mode 000 case: this test runs as root, which reads any file");
    } else {
        let view = scan(&sb.env());
        assert_eq!(
            statuses(&view),
            vec![(String::new(), Status::Unreadable)],
            "a file the app cannot read: one unreadable row"
        );
    }
    set_mode(&cursor, 0o600);

    let sb = sandbox();
    let target = sb.root.join("dots/cursor.json");
    fs::create_dir_all(target.parent().expect("the dots folder")).expect("create dots");
    fs::write(&target, r#"{"mcpServers": {"linked": {"command": "npx"}}}"#)
        .expect("write the link target");
    fs::create_dir_all(sb.home.join(".cursor")).expect("create the Cursor folder");
    symlink(&target, sb.home.join(CURSOR)).expect("link the Cursor file");
    let view = scan(&sb.env());
    assert_eq!(
        statuses(&view),
        vec![("linked".to_string(), Status::Wrappable)],
        "a client file that is a symlink: the scan reads its target"
    );

    let sb = sandbox();
    let history = "h".repeat(1_100_000);
    let big = sb.put(
        ".claude.json",
        &json!({
            "mcpServers": {"big-user": {"command": "npx"}},
            "projects": {"/history": {"history": history}},
        })
        .to_string(),
    );
    assert!(
        fs::metadata(&big).map_or(0, |metadata| metadata.len()) > 1_048_576,
        "the fixture is over 1 MiB"
    );
    let view = scan(&sb.env());
    assert_eq!(
        statuses(&view),
        vec![("big-user".to_string(), Status::Wrappable)],
        "a ~/.claude.json over 1 MiB: read whole, and its rows listed"
    );

    let platforms: [(Platform, &[(&str, &str)]); 2] = [
        (
            Platform::Linux,
            &[("vscode-linux", ".config/Code/User/mcp.json")],
        ),
        (
            Platform::MacOs,
            &[
                (
                    "desktop-srv",
                    "Library/Application Support/Claude/claude_desktop_config.json",
                ),
                (
                    "vscode-mac",
                    "Library/Application Support/Code/User/mcp.json",
                ),
            ],
        ),
    ];
    for (platform, expected) in platforms {
        let sb = sandbox();
        sb.put(
            "Library/Application Support/Claude/claude_desktop_config.json",
            r#"{"mcpServers": {"desktop-srv": {"command": "npx"}}}"#,
        );
        sb.put(
            "Library/Application Support/Code/User/mcp.json",
            r#"{"servers": {"vscode-mac": {"command": "npx"}}}"#,
        );
        sb.put(
            ".config/Code/User/mcp.json",
            r#"{"servers": {"vscode-linux": {"command": "npx"}}}"#,
        );
        let env = HostEnv {
            platform,
            ..sb.env()
        };
        let mut found: Vec<(String, String)> = scan(&env)
            .rows
            .iter()
            .map(|row| (row.server.clone(), row.file.clone()))
            .collect();
        found.sort();
        let expected: Vec<(String, String)> = expected
            .iter()
            .map(|(server, relative)| {
                (
                    server.to_string(),
                    sb.home.join(relative).display().to_string(),
                )
            })
            .collect();
        assert_eq!(
            found, expected,
            "{platform:?}: Claude Desktop only on macOS, and the VS Code path of the platform"
        );
    }
}
