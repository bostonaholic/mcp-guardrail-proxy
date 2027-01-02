use super::*;

pub(super) fn check_remove_and_add_results() {
    // A remove that exits 0 and leaves the original entry.
    let sb = sandbox();
    let original_text = claude_text(json!({"db": original_db()}));
    let claude = sb.put(".claude.json", &original_text);
    let stub = install_claude(&sb, vec![call(None, 0)]);
    let report = wrap_one(&sb, user_db());
    assert_eq!(
        outcomes(&report),
        vec![Outcome::Failed],
        "a remove that left the entry"
    );
    assert_eq!(
        claude_calls(&stub).len(),
        1,
        "a remove that left the entry: one call"
    );
    assert_eq!(
        fs::read_to_string(&claude).ok(),
        Some(original_text),
        "a remove that left the entry: nothing changed"
    );
    assert!(
        !sb.kept_copy(".claude.json").exists(),
        "a remove that left the entry: the read confirms the original, so the kept copy goes"
    );

    // A remove that fails and leaves no entry.
    let sb = sandbox();
    sb.put(".claude.json", &claude_text(json!({"db": original_db()})));
    let stub = install_claude(
        &sb,
        vec![
            call(Some(claude_text(json!({}))), 1),
            call(Some(claude_text(json!({"db": original_db()}))), 0),
        ],
    );
    let report = wrap_one(&sb, user_db());
    let calls = claude_calls(&stub);
    assert_eq!(
        outcomes(&report),
        vec![Outcome::Failed],
        "a failed remove: {report:?}"
    );
    assert_eq!(
        calls.get(1).and_then(add_json),
        Some((
            "db".to_string(),
            original_db(),
            strings(&["--scope", "user"])
        )),
        "a failed remove that left no entry: the add-back sends the original"
    );
    assert_eq!(
        stored_user_entry(&sb, "db"),
        original_db(),
        "a failed remove: the original is back"
    );

    // A remove that leaves the entry in another form.
    let sb = sandbox();
    sb.put(".claude.json", &claude_text(json!({"db": original_db()})));
    let stub = install_claude(
        &sb,
        vec![call(
            Some(claude_text(
                json!({"db": {"command": "/usr/bin/db-server"}}),
            )),
            0,
        )],
    );
    let report = wrap_one(&sb, user_db());
    let kept = sb.kept_copy(".claude.json");
    assert_eq!(
        outcomes(&report),
        vec![Outcome::Failed],
        "another form: {report:?}"
    );
    assert_eq!(
        claude_calls(&stub).len(),
        1,
        "another form: no more calls run"
    );
    assert!(kept.exists(), "another form: the kept copy stays");
    assert!(
        messages(&report).contains(&kept.display().to_string()),
        "another form: the message names the kept copy: {}",
        messages(&report)
    );

    // An add-json that exits non-zero but stores the sent entry.
    let sb = sandbox();
    sb.put(".claude.json", &claude_text(json!({"db": original_db()})));
    let stub = install_claude(
        &sb,
        vec![
            call(Some(claude_text(json!({}))), 0),
            call(Some(claude_text(json!({"db": wrapped_db(&sb)}))), 1),
        ],
    );
    let report = wrap_one(&sb, user_db());
    assert_eq!(
        outcomes(&report),
        vec![Outcome::Wrapped],
        "an add-json that failed but stored the entry: {report:?}"
    );
    assert_eq!(
        claude_calls(&stub).len(),
        2,
        "a stored add-json: no add-back"
    );

    // An add-json that fails and stores nothing.
    let sb = sandbox();
    sb.put(".claude.json", &claude_text(json!({"db": original_db()})));
    let stub = install_claude(
        &sb,
        vec![
            call(Some(claude_text(json!({}))), 0),
            call(None, 1),
            call(Some(claude_text(json!({"db": original_db()}))), 0),
        ],
    );
    let report = wrap_one(&sb, user_db());
    let calls = claude_calls(&stub);
    assert_eq!(
        outcomes(&report),
        vec![Outcome::Failed],
        "a failed add-json: {report:?}"
    );
    assert_eq!(
        calls.get(2).and_then(add_json),
        Some((
            "db".to_string(),
            original_db(),
            strings(&["--scope", "user"])
        )),
        "a failed add-json that stored nothing: the add-back runs"
    );
    assert!(
        !sb.kept_copy(".claude.json").exists(),
        "a confirmed add-back: the kept copy goes"
    );

    // A failed add-back.
    let sb = sandbox();
    sb.put(".claude.json", &claude_text(json!({"db": original_db()})));
    let stub = install_claude(
        &sb,
        vec![
            call(Some(claude_text(json!({}))), 0),
            call(None, 1),
            call(None, 1),
        ],
    );
    let report = wrap_one(&sb, user_db());
    let kept = sb.kept_copy(".claude.json");
    assert_eq!(
        outcomes(&report),
        vec![Outcome::Failed],
        "a failed add-back: {report:?}"
    );
    assert_eq!(
        claude_calls(&stub).len(),
        3,
        "a failed add-back: three calls"
    );
    assert!(
        messages(&report).contains("Server db is removed, and the app could not add it back.")
            && messages(&report).contains(&kept.display().to_string()),
        "a failed add-back: the message names the kept copy: {}",
        messages(&report)
    );
    assert!(kept.exists(), "a failed add-back: the kept copy stays");

    // An add-json that drops cwd.
    let sb = sandbox();
    let mut with_cwd = original_db();
    with_cwd["cwd"] = json!("/srv/db-home");
    sb.put(".claude.json", &claude_text(json!({"db": with_cwd})));
    let stub = install_claude(
        &sb,
        vec![
            call(Some(claude_text(json!({}))), 0),
            call(Some(claude_text(json!({"db": wrapped_db(&sb)}))), 0),
        ],
    );
    let report = wrap_one(&sb, user_db());
    let kept = sb.kept_copy(".claude.json");
    let message = messages(&report);
    assert_eq!(
        outcomes(&report),
        vec![Outcome::Failed],
        "a dropped cwd: {report:?}"
    );
    assert_eq!(
        claude_calls(&stub).len(),
        2,
        "a dropped cwd: no more calls run"
    );
    assert!(
        message.contains("cwd")
            && !message.contains("/srv/db-home")
            && message.contains(&kept.display().to_string()),
        "a dropped cwd: the message names cwd and the kept copy, with no value: {message}"
    );
    assert!(kept.exists(), "a dropped cwd: the kept copy stays");

    // A ~/.claude.json that does not parse after a call.
    let sb = sandbox();
    sb.put(".claude.json", &claude_text(json!({"db": original_db()})));
    let stub = install_claude(&sb, vec![call(Some("{not json".to_string()), 0)]);
    let report = wrap_one(&sb, user_db());
    assert_eq!(
        outcomes(&report),
        vec![Outcome::Failed],
        "no parse after a call"
    );
    assert_eq!(
        claude_calls(&stub).len(),
        1,
        "no parse after a call: no more calls run"
    );
    assert!(
        sb.kept_copy(".claude.json").exists(),
        "no parse after a call: the kept copy stays"
    );

    // A failed call shows its exit status, and no secret from its output.
    let sb = sandbox();
    sb.put(".claude.json", &claude_text(json!({"db": original_db()})));
    install_claude(
        &sb,
        vec![ClaudeCall {
            state: None,
            exit: 97,
            stderr: format!("{SECRET}\n").into_bytes(),
        }],
    );
    let report = wrap_one(&sb, user_db());
    let message = without_root(&sb, &messages(&report));
    assert_eq!(
        outcomes(&report),
        vec![Outcome::Failed],
        "a failed call: {report:?}"
    );
    assert!(
        message.contains("97") && !message.contains(SECRET),
        "a failed call shows its exit status and none of its secret output: {message}"
    );

    // After an unrecovered row, the next Claude Code row is skipped.
    let sb = sandbox();
    let search = json!({"command": "/usr/bin/search-server"});
    sb.put(
        ".claude.json",
        &claude_text(json!({"db": original_db(), "search": search.clone()})),
    );
    let stub = install_claude(
        &sb,
        vec![call(
            Some(claude_text(
                json!({"db": {"command": "/usr/bin/db-server"}, "search": search}),
            )),
            0,
        )],
    );
    let report = wrap_request(
        &Mutex::new(()),
        &sb.env(),
        &[user_db(), server(ClientId::ClaudeCodeUser, "search")],
        SECS,
    );
    assert_eq!(
        outcomes(&report),
        vec![Outcome::Failed, Outcome::Skipped],
        "an unrecovered Claude Code row stops the next: {report:?}"
    );
    assert!(
        messages(&report).contains(STOPPED_FILE),
        "the skipped Claude Code row: {}",
        messages(&report)
    );
    assert_eq!(
        claude_calls(&stub).len(),
        1,
        "the skipped row starts no call"
    );
}
