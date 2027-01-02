use super::*;

fn sh(script: &str) -> Command {
    let mut command = Command::new("/bin/sh");
    command.arg("-c").arg(script);
    command
}

fn exit_code(run: &ChildRun) -> Option<i32> {
    run.exit.and_then(|status| status.code())
}

fn pid_in(path: &Path) -> Option<rustix::process::Pid> {
    let text = fs::read_to_string(path).ok()?;
    rustix::process::Pid::from_raw(text.trim().parse().ok()?)
}

fn process_is_gone(pid: rustix::process::Pid) -> bool {
    rustix::process::test_kill_process(pid).is_err()
}

#[test]
fn a_child_ends_within_its_time_bound_and_keeps_whole_output_or_none() {
    let run = run_child(
        &mut sh("printf out; printf err >&2; exit 3"),
        Duration::from_secs(10),
    )
    .map_err(|error| error.to_string());
    assert_eq!(
        run.as_ref()
            .map(|run| (exit_code(run), run.stdout.clone(), run.stderr.clone())),
        Ok((
            Some(3),
            ChildOutput::Whole(b"out".to_vec()),
            ChildOutput::Whole(b"err".to_vec())
        )),
        "a short exit gives both streams"
    );

    let run = run_child(
        &mut sh("/usr/bin/head -c 65536 /dev/zero"),
        Duration::from_secs(10),
    )
    .map(|run| run.stdout)
    .map_err(|error| error.to_string());
    assert_eq!(
        run,
        Ok(ChildOutput::Whole(vec![0; 65_536])),
        "stdout of exactly 65,536 bytes is read whole"
    );
    let run = run_child(
        &mut sh("/usr/bin/head -c 65537 /dev/zero"),
        Duration::from_secs(10),
    )
    .map(|run| run.stdout)
    .map_err(|error| error.to_string());
    assert_eq!(
        run,
        Ok(ChildOutput::TooLong),
        "stdout of 65,537 bytes gives no text"
    );

    let dir = tempfile::tempdir().expect("create a temp dir");
    let child_pid = dir.path().join("child.pid");
    let grandchild_pid = dir.path().join("grandchild.pid");
    let script = format!(
        "echo $$ > '{}'; printf partial; printf partial >&2; sleep 30 & echo $! > '{}'; wait",
        child_pid.display(),
        grandchild_pid.display()
    );
    let run = run_child(&mut sh(&script), Duration::from_millis(500))
        .map(|run| (run.exit, run.stdout, run.stderr))
        .map_err(|error| error.to_string());
    assert_eq!(
        run,
        Ok((None, ChildOutput::Dropped, ChildOutput::Dropped)),
        "a child past its timeout keeps no text for either stream"
    );
    let child = pid_in(&child_pid);
    assert!(
        child.is_some_and(process_is_gone),
        "the app reaps the child it killed"
    );
    let grandchild = pid_in(&grandchild_pid);
    assert!(
        grandchild.is_some_and(|pid| wait_until(Duration::from_secs(5), || process_is_gone(pid))),
        "the grandchild in the child's process group is gone too"
    );

    let dir = tempfile::tempdir().expect("create a temp dir");
    let holder_pid = dir.path().join("holder.pid");
    let script = format!(
        "sleep 30 & echo $! > '{}'; printf done",
        holder_pid.display()
    );
    let start = Instant::now();
    let run = run_child(&mut sh(&script), Duration::from_secs(20))
        .map(|run| (exit_code(&run), run.stdout))
        .map_err(|error| error.to_string());
    let elapsed = start.elapsed();
    if let Some(pid) = pid_in(&holder_pid) {
        let _ = Command::new("kill")
            .arg("-9")
            .arg(pid.as_raw_pid().to_string())
            .status();
    }
    assert_eq!(
        run,
        Ok((Some(0), ChildOutput::Whole(b"done".to_vec()))),
        "a descendant that holds stdout open does not hold the app"
    );
    assert!(
        elapsed < Duration::from_secs(10),
        "the return waits for the child only, not its descendant: {elapsed:?}"
    );

    let run = run_child(&mut sh("cat; printf done"), Duration::from_secs(10))
        .map(|run| (exit_code(&run), run.stdout))
        .map_err(|error| error.to_string());
    assert_eq!(
        run,
        Ok((Some(0), ChildOutput::Whole(b"done".to_vec()))),
        "a child that reads stdin gets end of file at once"
    );

    let dir = tempfile::tempdir().expect("create a temp dir");
    let pid_file = dir.path().join("child.pid");
    let go = dir.path().join("go");
    let script = format!(
        "echo $$ > '{pid}'; i=0; while [ ! -f '{go}' ] && [ $i -lt 400 ]; do sleep 0.05; i=$((i + 1)); done",
        pid = pid_file.display(),
        go = go.display()
    );
    let runner = std::thread::spawn(move || {
        run_child(&mut sh(&script), Duration::from_secs(30)).map(|run| exit_code(&run))
    });
    let started = wait_until(Duration::from_secs(10), || pid_in(&pid_file).is_some());
    let ids = pid_in(&pid_file).map(|pid| {
        (
            pid,
            rustix::process::getpgid(Some(pid)).ok(),
            rustix::process::getsid(Some(pid)).ok(),
        )
    });
    fs::write(&go, "").expect("let the child end");
    let ended = runner.join().expect("the runner thread ends");
    assert!(started, "the child starts");
    assert!(
        ids.is_some_and(|(pid, group, session)| group == Some(pid) && session == Some(pid)),
        "the child leads a new session: its process group id and session id equal its pid: {ids:?}"
    );
    assert_eq!(
        ended.map_err(|error| error.to_string()),
        Ok(Some(0)),
        "the session child exits 0"
    );
}

#[test]
fn the_login_shell_path_finds_the_binary_and_bare_commands() {
    let sb = sandbox();
    write_script(
        &sb.shell,
        b"#!/bin/sh\nprintf 'Welcome!\\n__MCP_GUARDRAIL_PATH__=/wrong/first\\nmotd\\n'\nprintf '__MCP_GUARDRAIL_PATH__=/right/bin:/also/bin\\ntrailing noise\\n'\n",
    );
    assert_eq!(
        login_path(&sb.env()),
        LoginPath {
            path: Some(OsString::from("/right/bin:/also/bin")),
            note: None,
        },
        "the PATH is the text after the last marker, up to the end of that line"
    );

    for (label, shell) in [
        ("an unset SHELL", None),
        ("a relative SHELL", Some(OsString::from("sh"))),
    ] {
        let sb = sandbox();
        let env = HostEnv { shell, ..sb.env() };
        let found = login_path(&env);
        assert_eq!(found.note, None, "{label}: /bin/sh prints the marker");
        assert!(
            found.path.is_some_and(|path| !path.is_empty()),
            "{label}: /bin/sh gives a PATH"
        );
    }

    let failing_shells: [(&str, &[u8]); 2] = [
        (
            "a shell that exits non-zero",
            b"#!/bin/sh\nprintf '__MCP_GUARDRAIL_PATH__=/from/shell\\n'\nexit 3\n",
        ),
        (
            "a shell that prints over 64 KiB",
            b"#!/bin/sh\n/usr/bin/head -c 70000 /dev/zero | /usr/bin/tr '\\0' 'x'\nprintf '\\n__MCP_GUARDRAIL_PATH__=/from/shell\\n'\n",
        ),
    ];
    for (label, body) in failing_shells {
        let sb = sandbox();
        write_script(&sb.shell, body);
        let found = login_path(&sb.env());
        assert_eq!(found.path, sb.env().path, "{label}: the app's own PATH");
        assert!(found.note.is_some(), "{label}: a note says so");
    }

    let sb = sandbox();
    let install_root = sb.root.join("install-root");
    let cargo_home = sb.root.join("cargo-home");
    write_script(
        &install_root.join("bin/mcp-guardrail-proxy"),
        OK_PROXY.as_bytes(),
    );
    write_script(
        &cargo_home.join("bin/mcp-guardrail-proxy"),
        OK_PROXY.as_bytes(),
    );
    write_script(
        &sb.home.join(".cargo/bin/mcp-guardrail-proxy"),
        OK_PROXY.as_bytes(),
    );
    let empty = sb.root.join("empty-bin");
    fs::create_dir_all(&empty).expect("create an empty PATH folder");
    let empty = empty.into_os_string();
    let env = HostEnv {
        cargo_install_root: Some(install_root.clone().into_os_string()),
        cargo_home: Some(cargo_home.clone().into_os_string()),
        ..sb.env()
    };
    assert_eq!(
        find_binary(&env, Some(&sb.login)),
        Some(sb.bin.join("mcp-guardrail-proxy")),
        "a binary on the login PATH comes before the cargo path"
    );
    assert_eq!(
        find_binary(&env, Some(&empty)),
        Some(install_root.join("bin/mcp-guardrail-proxy")),
        "with none on the PATH: CARGO_INSTALL_ROOT first"
    );
    let env = HostEnv {
        cargo_install_root: None,
        ..env
    };
    assert_eq!(
        find_binary(&env, Some(&empty)),
        Some(cargo_home.join("bin/mcp-guardrail-proxy")),
        "with none on the PATH and no CARGO_INSTALL_ROOT: CARGO_HOME"
    );
    let env = HostEnv {
        cargo_home: None,
        ..env
    };
    assert_eq!(
        find_binary(&env, Some(&empty)),
        Some(sb.home.join(".cargo/bin/mcp-guardrail-proxy")),
        "with neither variable: $HOME/.cargo"
    );

    let sb = sandbox();
    let cursor = sb.put(CURSOR, r#"{"mcpServers": {"files": {"command": "npx"}}}"#);
    let env = HostEnv {
        path: Some(OsString::from("/usr/bin:/bin")),
        ..sb.env()
    };
    let report = wrap_request(
        &Mutex::new(()),
        &env,
        &[server(ClientId::Cursor, "files")],
        SECS,
    );
    assert_eq!(
        outcomes(&report),
        vec![Outcome::Wrapped],
        "a wrap with the login PATH: {report:?}"
    );
    let written: Value = fs::read_to_string(&cursor)
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default();
    assert_eq!(
        written["mcpServers"]["files"],
        json!({
            "command": sb.bin_text(),
            "args": ["proxy", "--audit-log", sb.audit_text(), "--", sb.npx_text()],
        }),
        "a bare npx on the login PATH goes into the entry as its full path"
    );
}

#[test]
fn a_wrap_starts_only_after_check_policy_passes() {
    let sb = sandbox();
    let cursor = sb.put(CURSOR, CURSOR_TEXT);
    let report = wrap_request(
        &Mutex::new(()),
        &sb.env(),
        &[server(ClientId::Cursor, "files")],
        SECS,
    );
    assert_eq!(
        outcomes(&report),
        vec![Outcome::Wrapped],
        "exit 0 with policy OK: the wrap runs: {report:?}"
    );
    assert_eq!(
        fs::read_to_string(&cursor).ok(),
        Some(wrapped_cursor_text(&sb)),
        "exit 0 with policy OK: the file is wrapped"
    );

    let refusals: [(&str, &str, Option<&str>, Option<&str>); 3] = [
        (
            "exit 1",
            "#!/bin/sh\necho 'loading policies/default-policy.toml' >&2\necho 'error: rule block-exfil has no pattern' >&2\necho '' >&2\nexit 1\n",
            Some("error: rule block-exfil has no pattern"),
            Some("loading policies/default-policy.toml"),
        ),
        (
            "stdout over 64 KiB",
            "#!/bin/sh\nprintf 'policy OK: '\n/usr/bin/head -c 70000 /dev/zero | /usr/bin/tr '\\0' 'x'\nexit 0\n",
            None,
            None,
        ),
        (
            "stdout without the policy OK: start",
            "#!/bin/sh\necho 'all good: 12 rules'\nexit 0\n",
            None,
            None,
        ),
    ];
    for (label, proxy, error_has, error_lacks) in refusals {
        let sb = sandbox();
        write_script(&sb.bin.join("mcp-guardrail-proxy"), proxy.as_bytes());
        sb.put(CURSOR, CURSOR_TEXT);
        let before = tree(&sb.root);
        let report = wrap_request(
            &Mutex::new(()),
            &sb.env(),
            &[server(ClientId::Cursor, "files")],
            SECS,
        );
        assert!(report.is_err(), "{label}: the wrap refuses: {report:?}");
        assert!(
            error_has.is_none_or(|text| messages(&report).contains(text)),
            "{label}: the refusal shows the last non-empty stderr line: {report:?}"
        );
        assert!(
            error_lacks.is_none_or(|text| !messages(&report).contains(text)),
            "{label}: the refusal shows only the last line: {report:?}"
        );
        assert_eq!(
            tree(&sb.root),
            before,
            "{label}: every client file, backup, kept copy name, and the audit folder stay as they were"
        );
    }
}
