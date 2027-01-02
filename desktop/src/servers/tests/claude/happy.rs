use super::*;

#[test]
fn a_claude_code_row_ends_by_what_claude_json_holds() {
    // User scope.
    let sb = sandbox();
    sb.put(".claude.json", &claude_text(json!({"db": original_db()})));
    let stub = install_claude(
        &sb,
        vec![
            call(Some(claude_text(json!({}))), 0),
            call(Some(claude_text(json!({"db": wrapped_db(&sb)}))), 0),
        ],
    );
    let report = wrap_one(&sb, user_db());
    let calls = claude_calls(&stub);
    assert_eq!(
        outcomes(&report),
        vec![Outcome::Wrapped],
        "user scope: {report:?}"
    );
    assert_eq!(
        calls.first().map(|log| log.args.clone()),
        Some(strings(&["mcp", "remove", "db", "--scope", "user"])),
        "user scope: the remove call"
    );
    assert_eq!(
        calls
            .first()
            .map(|log| (log.backup.clone(), log.kept.clone())),
        Some(("yes".to_string(), "yes".to_string())),
        "user scope: the backup and the kept copy exist before the remove"
    );
    assert_eq!(
        calls.get(1).and_then(add_json),
        Some((
            "db".to_string(),
            wrapped_db(&sb),
            strings(&["--scope", "user"])
        )),
        "user scope: the add-json call sends the step 6 entry"
    );
    assert_eq!(calls.len(), 2, "user scope: two calls");
    assert!(
        calls
            .iter()
            .all(|log| log.path == sb.login_text() && log.traffic == "1"),
        "each child has the login PATH and CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1: {calls:?}"
    );
    assert!(
        !sb.kept_copy(".claude.json").exists(),
        "user scope: the kept copy is gone at the end"
    );
    assert!(
        messages(&report).contains("Start a new Claude Code session"),
        "user scope: the message says to start a new session: {}",
        messages(&report)
    );

    // Local scope.
    let sb = sandbox();
    let real = sb.root.join("project-real");
    fs::create_dir_all(&real).expect("create the project folder");
    let link = sb.root.join("project-link");
    symlink(&real, &link).expect("link the project folder");
    let project = link.display().to_string();
    let local_file = |entry: Value| {
        serde_json::to_string_pretty(&json!({
            "projects": {project.clone(): {"mcpServers": entry}},
        }))
        .expect("serialize ~/.claude.json")
    };
    sb.put(
        ".claude.json",
        &local_file(json!({"local-db": original_db()})),
    );
    let stub = install_claude(
        &sb,
        vec![
            call(Some(local_file(json!({}))), 0),
            call(Some(local_file(json!({"local-db": wrapped_db(&sb)}))), 0),
        ],
    );
    let report = wrap_one(
        &sb,
        ServerId {
            client: ClientId::ClaudeCodeLocal,
            project: Some(project.clone()),
            name: "local-db".to_string(),
        },
    );
    let calls = claude_calls(&stub);
    let real_text = fs::canonicalize(&real)
        .expect("resolve the project folder")
        .display()
        .to_string();
    assert_eq!(
        outcomes(&report),
        vec![Outcome::Wrapped],
        "local scope: {report:?}"
    );
    assert_eq!(
        calls.first().map(|log| log.args.clone()),
        Some(strings(&["mcp", "remove", "local-db", "--scope", "local"])),
        "local scope: the remove call"
    );
    assert_eq!(
        calls.get(1).and_then(add_json),
        Some((
            "local-db".to_string(),
            wrapped_db(&sb),
            strings(&["--scope", "local"])
        )),
        "local scope: the add-json call"
    );
    assert!(
        calls.len() == 2
            && calls
                .iter()
                .all(|log| log.pwd == real_text && log.pwd_env == project),
        "local scope: the project folder is the working folder and PWD: {calls:?}"
    );
    assert!(
        messages(&report).contains(&project),
        "local scope: the message names the folder: {}",
        messages(&report)
    );

    // A name with a space and a quote.
    let sb = sandbox();
    let name = "my 'db' server";
    sb.put(".claude.json", &claude_text(json!({name: original_db()})));
    let stub = install_claude(
        &sb,
        vec![
            call(Some(claude_text(json!({}))), 0),
            call(Some(claude_text(json!({name: wrapped_db(&sb)}))), 0),
        ],
    );
    let report = wrap_one(&sb, server(ClientId::ClaudeCodeUser, name));
    let calls = claude_calls(&stub);
    assert_eq!(
        outcomes(&report),
        vec![Outcome::Wrapped],
        "an odd name: {report:?}"
    );
    assert_eq!(
        calls.first().map(|log| log.args.clone()),
        Some(strings(&["mcp", "remove", name, "--scope", "user"])),
        "a name with a space and a quote reaches claude as one argument"
    );

    // A local-scope project that is no longer a key under projects.
    let sb = sandbox();
    sb.put(
        ".claude.json",
        &json!({"projects": {"/projects/other": {"mcpServers": {"db": original_db()}}}})
            .to_string(),
    );
    let stub = install_claude(&sb, vec![call(None, 0)]);
    let report = wrap_one(
        &sb,
        ServerId {
            client: ClientId::ClaudeCodeLocal,
            project: Some("/projects/gone".to_string()),
            name: "db".to_string(),
        },
    );
    assert_eq!(
        outcomes(&report),
        vec![Outcome::Skipped],
        "a gone project: {report:?}"
    );
    assert!(
        messages(&report).contains("no longer in")
            && messages(&report).contains(&sb.home.join(".claude.json").display().to_string()),
        "a gone project: the message: {}",
        messages(&report)
    );
    assert!(
        claude_calls(&stub).is_empty(),
        "a gone project: no claude call"
    );

    // The selected entry changed between the first read and the remove.
    let changed_files = [
        ("gone", claude_text(json!({}))),
        (
            "different",
            claude_text(
                json!({"db": {"command": "/usr/bin/db-server", "args": ["--port", "5432"], "env": {"DB_TOKEN": "tok-other-999"}}}),
            ),
        ),
        (
            "one more env key",
            claude_text(
                json!({"db": {"command": "/usr/bin/db-server", "args": ["--port", "5432"], "env": {"DB_TOKEN": SECRET, "EXTRA": "x"}}}),
            ),
        ),
        ("a file that does not parse", "{not json".to_string()),
    ];
    for (label, now) in changed_files {
        let sb = sandbox();
        let claude = sb.put(".claude.json", &claude_text(json!({"db": original_db()})));
        let first = file_state(&claude);
        fs::write(&claude, now).expect("change ~/.claude.json after the first read");
        let stub = install_claude(&sb, vec![call(None, 0), call(None, 0)]);
        let setup = RowSetup::new(&sb, user_db());
        let mut kept = None;
        let end = wrap_row_from(&setup.inputs(), first, &mut kept);
        assert_eq!(end.outcome, Outcome::Failed, "{label}: {end:?}");
        assert!(
            end.message.contains(CHANGED),
            "{label}: the message: {}",
            end.message
        );
        assert!(
            claude_calls(&stub).is_empty(),
            "{label}: the stub gets no call"
        );
        assert!(
            !sb.kept_copy(".claude.json").exists(),
            "{label}: no kept copy stays"
        );
    }

    // An entry over the cap at wrap time.
    let sb = sandbox();
    let big = json!({"command": "/usr/bin/db-server", "env": {"PAD": "p".repeat(70_000)}});
    sb.put(".claude.json", &claude_text(json!({"db": big})));
    let backup = sb.put(".claude.json.bak-guardrail", "an older backup");
    let stub = install_claude(&sb, vec![call(None, 0)]);
    let report = wrap_one(&sb, user_db());
    assert_eq!(
        outcomes(&report),
        vec![Outcome::Skipped],
        "over the cap: {report:?}"
    );
    assert!(
        messages(&report).contains(CAP_REASON),
        "over the cap: the reason: {}",
        messages(&report)
    );
    assert!(
        claude_calls(&stub).is_empty(),
        "over the cap: the stub gets no call"
    );
    assert_eq!(
        fs::read_to_string(&backup).ok().as_deref(),
        Some("an older backup"),
        "over the cap: the backup does not change"
    );
    assert!(
        !sb.kept_copy(".claude.json").exists(),
        "over the cap: no kept copy exists"
    );

    super::recovery::check_remove_and_add_results();
}
