use super::*;

struct AuditCase {
    label: &'static str,
    /// Builds the case under the sandbox and gives the audit log path.
    prepare: fn(&Sandbox) -> PathBuf,
    problem_has: Option<&'static str>,
}

const LINK_TO_MISSING: &str = "The audit log path is a link to a file that does not exist.";

const SCAN_REFUSALS: [AuditCase; 15] = [
    AuditCase {
        label: "a path that is not UTF-8",
        prepare: |sb| sb.root.join(OsStr::from_bytes(b"logs-\xff/audit.jsonl")),
        problem_has: None,
    },
    AuditCase {
        label: "an empty path",
        prepare: |_| PathBuf::new(),
        problem_has: None,
    },
    AuditCase {
        label: "a relative path",
        prepare: |_| PathBuf::from("audit.jsonl"),
        problem_has: None,
    },
    AuditCase {
        label: "a client file that exists",
        prepare: |sb| sb.put(CURSOR, r#"{"mcpServers": {}}"#),
        problem_has: None,
    },
    AuditCase {
        label: "a client file that does not exist, ~/.cursor/mcp.json with no Cursor",
        prepare: |sb| sb.home.join(CURSOR),
        problem_has: None,
    },
    AuditCase {
        label: "a path under a folder link to ~/.cursor",
        prepare: |sb| {
            fs::create_dir_all(sb.home.join(".cursor")).expect("create the Cursor folder");
            symlink(sb.home.join(".cursor"), sb.home.join("dots"))
                .expect("link a folder to ~/.cursor");
            sb.home.join("dots/mcp.json")
        },
        problem_has: None,
    },
    AuditCase {
        label: "a missing folder under a link to the home folder",
        prepare: |sb| {
            symlink(&sb.home, sb.root.join("home-link")).expect("link to the home folder");
            sb.root.join("home-link/.cursor/mcp.json")
        },
        problem_has: None,
    },
    AuditCase {
        label: "a .. after a missing folder",
        prepare: |sb| sb.home.join("missing/../.cursor/mcp.json"),
        problem_has: None,
    },
    AuditCase {
        label: "a path that differs in ASCII case",
        prepare: |sb| sb.home.join(".Cursor/MCP.json"),
        problem_has: None,
    },
    AuditCase {
        label: "a symlink to a client file",
        prepare: |sb| {
            let cursor = sb.put(CURSOR, r#"{"mcpServers": {}}"#);
            let link = sb.home.join("audit-link.jsonl");
            symlink(cursor, &link).expect("link the audit path to a client file");
            link
        },
        problem_has: None,
    },
    AuditCase {
        label: "a hard link to a client file",
        prepare: |sb| {
            let cursor = sb.put(CURSOR, r#"{"mcpServers": {}}"#);
            let link = sb.home.join("audit-hard.jsonl");
            fs::hard_link(cursor, &link).expect("hard link the audit path to a client file");
            link
        },
        problem_has: None,
    },
    AuditCase {
        label: "a file name that holds .bak-guardrail",
        prepare: |sb| sb.home.join("logs/audit.bak-guardrail.jsonl"),
        problem_has: None,
    },
    AuditCase {
        label: "a symlink to a backup",
        prepare: |sb| {
            let backup = sb.put(".cursor/mcp.json.bak-guardrail", r#"{"mcpServers": {}}"#);
            fs::create_dir_all(sb.home.join("logs")).expect("create the logs folder");
            let link = sb.home.join("logs/audit.jsonl");
            symlink(backup, &link).expect("link the audit path to a backup");
            link
        },
        problem_has: None,
    },
    AuditCase {
        label: "a symlink to a kept copy",
        prepare: |sb| {
            let kept = sb.put(
                ".cursor/mcp.json.bak-guardrail-1794355200",
                r#"{"mcpServers": {}}"#,
            );
            fs::create_dir_all(sb.home.join("logs")).expect("create the logs folder");
            let link = sb.home.join("logs/audit.jsonl");
            symlink(kept, &link).expect("link the audit path to a kept copy");
            link
        },
        problem_has: None,
    },
    AuditCase {
        label: "a symlink to a missing file",
        prepare: |sb| {
            fs::create_dir_all(sb.home.join("logs")).expect("create the logs folder");
            let link = sb.home.join("logs/audit.jsonl");
            symlink(sb.home.join("nowhere.jsonl"), &link)
                .expect("link the audit path to a missing file");
            link
        },
        problem_has: Some(LINK_TO_MISSING),
    },
];

const WRAP_REFUSALS: [AuditCase; 3] = [
    AuditCase {
        label: "a folder",
        prepare: |sb| {
            let folder = sb.home.join("logs");
            fs::create_dir_all(&folder).expect("create a folder at the audit path");
            folder
        },
        problem_has: Some("is a folder"),
    },
    AuditCase {
        label: "an audit folder that cannot be created",
        prepare: |sb| {
            sb.put("plain", "a file where a folder must go")
                .join("sub/audit.jsonl")
        },
        problem_has: Some("os error"),
    },
    AuditCase {
        label: "a named pipe",
        prepare: |sb| {
            let pipe = sb.home.join("audit.jsonl");
            mkfifo(&pipe);
            pipe
        },
        problem_has: None,
    },
];

#[test]
fn a_wrap_request_runs_only_when_the_binary_and_audit_log_pass() {
    for case in SCAN_REFUSALS {
        let sb = sandbox();
        sb.put(WINDSURF, WINDSURF_TEXT);
        let env = HostEnv {
            audit_log_path: (case.prepare)(&sb),
            ..sb.env()
        };
        let before = tree(&sb.root);
        let view = scan(&env);
        let problem = view.problem.clone().unwrap_or_default();
        assert!(
            !problem.is_empty(),
            "{}: the scan names why Wrap is off",
            case.label
        );
        assert!(
            case.problem_has.is_none_or(|text| problem.contains(text)),
            "{}: the problem {problem:?}",
            case.label
        );
        assert_eq!(
            selectable(&view),
            vec![("notes".to_string(), false)],
            "{}: the scan turns Wrap off",
            case.label
        );
        let report = wrap_request(
            &Mutex::new(()),
            &env,
            &[server(ClientId::Windsurf, "notes")],
            SECS,
        );
        assert!(
            report.is_err(),
            "{}: the wrap refuses: {report:?}",
            case.label
        );
        assert!(
            case.problem_has
                .is_none_or(|text| messages(&report).contains(text)),
            "{}: the refusal {report:?}",
            case.label
        );
        assert_eq!(
            tree(&sb.root),
            before,
            "{}: no file or folder is created or changed",
            case.label
        );
    }

    for case in WRAP_REFUSALS {
        let sb = sandbox();
        sb.put(WINDSURF, WINDSURF_TEXT);
        let env = HostEnv {
            audit_log_path: (case.prepare)(&sb),
            ..sb.env()
        };
        let before = tree(&sb.root);
        let report = within(Duration::from_secs(30), move || {
            wrap_request(
                &Mutex::new(()),
                &env,
                &[server(ClientId::Windsurf, "notes")],
                SECS,
            )
        })
        .unwrap_or_else(|| panic!("{}: the wrap returns, with no block", case.label));
        assert!(
            report.is_err(),
            "{}: the wrap refuses: {report:?}",
            case.label
        );
        assert!(
            case.problem_has
                .is_none_or(|text| messages(&report).contains(text)),
            "{}: the refusal names the cause: {report:?}",
            case.label
        );
        assert_eq!(tree(&sb.root), before, "{}: no file changes", case.label);
    }

    if runs_as_root() {
        eprintln!("skip the read-only log case: root opens any file for append");
    } else {
        let sb = sandbox();
        sb.put(WINDSURF, WINDSURF_TEXT);
        let log = sb.put(".local/state/mcp-guardrail/audit.jsonl", "");
        set_mode(&log, 0o444);
        let before = tree(&sb.root);
        let report = wrap_request(
            &Mutex::new(()),
            &sb.env(),
            &[server(ClientId::Windsurf, "notes")],
            SECS,
        );
        assert!(
            messages(&report).contains("os error") && report.is_err(),
            "a log that does not open for append: the OS error: {report:?}"
        );
        assert_eq!(
            tree(&sb.root),
            before,
            "a log that does not open: no file changes"
        );
    }

    let sb = sandbox();
    sb.put(WINDSURF, WINDSURF_TEXT);
    fs::remove_file(sb.bin.join("mcp-guardrail-proxy")).expect("remove the proxy stub");
    let view = scan(&sb.env());
    let cargo_path = sb
        .home
        .join(".cargo/bin/mcp-guardrail-proxy")
        .display()
        .to_string();
    let problem = view.problem.clone().unwrap_or_default();
    assert_eq!(view.binary, None, "no binary: binary is null");
    assert!(
        problem.contains("mcp-guardrail-proxy")
            && problem.contains("PATH")
            && problem.contains(&cargo_path),
        "no binary: the problem names the binary and both places: {problem:?}"
    );
    assert_eq!(
        selectable(&view),
        vec![("notes".to_string(), false)],
        "no binary: no row is selectable"
    );
    let report = wrap_request(
        &Mutex::new(()),
        &sb.env(),
        &[server(ClientId::Windsurf, "notes")],
        SECS,
    );
    assert_eq!(
        report.err(),
        view.problem,
        "no binary: wrap_servers returns the same text as an Err"
    );

    let sb = sandbox();
    let odd_bin = sb.root.join(OsStr::from_bytes(b"bin-\xff"));
    match fs::create_dir_all(&odd_bin) {
        Err(error) => eprintln!(
            "skip the binary path that is not UTF-8: this file system refuses the name: {error}"
        ),
        Ok(()) => {
            write_script(&odd_bin.join("mcp-guardrail-proxy"), OK_PROXY.as_bytes());
            fs::remove_file(sb.bin.join("mcp-guardrail-proxy")).expect("remove the proxy stub");
            let mut login = odd_bin.into_os_string().into_vec();
            login.extend_from_slice(b":/usr/bin:/bin");
            let sb = sb.with_login_path(OsString::from_vec(login));
            sb.put(WINDSURF, WINDSURF_TEXT);
            let view = scan(&sb.env());
            assert!(
                view.problem.is_some(),
                "a binary path that is not UTF-8: Wrap is off"
            );
            assert_eq!(
                selectable(&view),
                vec![("notes".to_string(), false)],
                "a binary path that is not UTF-8: no row is selectable"
            );
            let report = wrap_request(
                &Mutex::new(()),
                &sb.env(),
                &[server(ClientId::Windsurf, "notes")],
                SECS,
            );
            assert!(
                report.is_err(),
                "a binary path that is not UTF-8: the wrap refuses"
            );
        }
    }

    let sb = sandbox();
    sb.put(WINDSURF, WINDSURF_TEXT);
    let log = sb.env().audit_log_path;
    let report = wrap_request(
        &Mutex::new(()),
        &sb.env(),
        &[server(ClientId::Windsurf, "notes")],
        SECS,
    );
    assert_eq!(
        outcomes(&report),
        vec![Outcome::Wrapped],
        "a missing log: {report:?}"
    );
    assert_eq!(
        (
            fs::metadata(&log).map(|metadata| metadata.len()).ok(),
            mode_of(&log)
        ),
        (Some(0), 0o600),
        "a missing log: the wrap creates it empty with mode 0600"
    );

    let sb = sandbox();
    sb.put(WINDSURF, WINDSURF_TEXT);
    let env = HostEnv {
        platform: Platform::Other,
        ..sb.env()
    };
    assert_eq!(
        selectable(&scan(&env)),
        vec![("notes".to_string(), false)],
        "a platform other than macOS or Linux: no row is selectable"
    );

    let sb = sandbox();
    let windsurf = sb.put(WINDSURF, WINDSURF_TEXT);
    let lock = Mutex::new(());
    let busy = {
        let _running = lock.try_lock().expect("take the wrap lock");
        wrap_request(
            &lock,
            &sb.env(),
            &[server(ClientId::Windsurf, "notes")],
            SECS,
        )
    };
    assert_eq!(
        busy,
        Err("A wrap is already running.".to_string()),
        "a second call while a wrap runs"
    );
    assert_eq!(
        fs::read_to_string(&windsurf).ok().as_deref(),
        Some(WINDSURF_TEXT),
        "a second call: no file changes"
    );

    let sb = sandbox();
    let lock = Arc::new(Mutex::new(()));
    let poisoner = Arc::clone(&lock);
    let _ = std::thread::spawn(move || {
        let _held = poisoner.lock();
        panic!("poison the wrap lock");
    })
    .join();
    assert!(lock.is_poisoned(), "the fixture poisons the lock");
    assert_eq!(
        wrap_request(&lock, &sb.env(), &[], SECS).map(|report| report.results.len()),
        Ok(0),
        "a poisoned lock counts as free"
    );

    let sb = sandbox();
    let windsurf = sb.put(WINDSURF, WINDSURF_TEXT);
    assert_eq!(
        wrap_request(&Mutex::new(()), &sb.env(), &[], SECS).map(|report| report.results.len()),
        Ok(0),
        "an empty request: an empty report"
    );
    assert_eq!(
        names_in(&sb.home.join(".codeium/windsurf")),
        vec!["mcp_config.json".to_string()],
        "an empty request: no backup or kept copy"
    );
    assert_eq!(
        fs::read_to_string(&windsurf).ok().as_deref(),
        Some(WINDSURF_TEXT),
        "an empty request: no client file changes"
    );

    assert!(
        serde_json::from_value::<ServerId>(json!({"client": "zed", "project": null, "name": "x"}))
            .is_err(),
        "a request that names an unknown client: serde refuses it"
    );
    assert_eq!(
        serde_json::from_value::<ServerId>(
            json!({"client": "cursor", "project": null, "name": "github"})
        )
        .ok(),
        Some(server(ClientId::Cursor, "github")),
        "a known client name parses"
    );

    let sb = sandbox();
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
    assert_eq!(view.problem, None, "every check passes: no problem");
    assert_eq!(
        view.binary,
        Some(sb.bin_text()),
        "every check passes: the tab shows the binary a wrap uses"
    );
    assert_eq!(
        view.audit_log_path,
        sb.audit_text(),
        "every check passes: the tab shows the audit log a wrap uses"
    );
    assert_eq!(
        selectable(&view),
        vec![
            ("cursor-srv".to_string(), true),
            ("desktop-srv".to_string(), true),
            ("gemini-srv".to_string(), true),
            ("vscode-srv".to_string(), true),
            ("windsurf-srv".to_string(), true),
        ],
        "every check passes: each wrappable JSON row is selectable"
    );
}
