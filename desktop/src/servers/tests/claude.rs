use super::*;

fn original_db() -> Value {
    json!({"command": "/usr/bin/db-server", "args": ["--port", "5432"], "env": {"DB_TOKEN": SECRET}})
}

/// `original_db` as the step 6 entry of `INSTALL.md:146-155`.
fn wrapped_db(sb: &Sandbox) -> Value {
    json!({
        "command": sb.bin_text(),
        "args": ["proxy", "--audit-log", sb.audit_text(), "--", "/usr/bin/db-server", "--port", "5432"],
        "env": {"DB_TOKEN": SECRET},
    })
}

fn claude_text(user: Value) -> String {
    serde_json::to_string_pretty(&json!({"numStartups": 7, "mcpServers": user}))
        .expect("serialize ~/.claude.json")
}

struct ClaudeCall {
    /// The text the call leaves in `~/.claude.json`, or `None` to leave the file as it is.
    state: Option<String>,
    exit: u8,
    stderr: Vec<u8>,
}

fn call(state: Option<String>, exit: u8) -> ClaudeCall {
    ClaudeCall {
        state,
        exit,
        stderr: Vec::new(),
    }
}

/// Puts a stub `claude` on the login PATH. Call N copies its state over `~/.claude.json`,
/// prints its stderr, exits with its status, and logs its arguments, working folder, `PWD`,
/// `PATH`, the traffic variable, and whether the backup and the kept copy exist.
fn install_claude(sb: &Sandbox, calls: Vec<ClaudeCall>) -> PathBuf {
    let stub = sb.root.join("claude-stub");
    fs::create_dir_all(&stub).expect("create the stub folder");
    for (index, step) in calls.into_iter().enumerate() {
        let n = index + 1;
        if let Some(state) = step.state {
            fs::write(stub.join(format!("state-{n}")), state).expect("write a stub state");
        }
        fs::write(stub.join(format!("exit-{n}")), step.exit.to_string())
            .expect("write a stub exit");
        fs::write(stub.join(format!("stderr-{n}")), step.stderr).expect("write a stub stderr");
    }
    let claude_json = sb.home.join(".claude.json");
    let script = format!(
        r#"#!/bin/sh
d='{stub}'
n=$(/bin/cat "$d/count" 2>/dev/null || echo 0)
n=$((n + 1))
echo "$n" > "$d/count"
{{
  echo "call $n"
  for a in "$@"; do printf 'arg=%s\n' "$a"; done
  printf 'pwd=%s\n' "$(pwd -P)"
  printf 'PWD=%s\n' "$PWD"
  printf 'PATH=%s\n' "$PATH"
  printf 'TRAFFIC=%s\n' "$CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"
  if [ -f '{claude}.bak-guardrail' ]; then echo backup=yes; else echo backup=no; fi
  if [ -f '{kept}' ]; then echo kept=yes; else echo kept=no; fi
}} >> "$d/log"
if [ -f "$d/state-$n" ]; then /bin/cp "$d/state-$n" '{claude}'; fi
if [ -f "$d/stderr-$n" ]; then /bin/cat "$d/stderr-$n" >&2; fi
if [ -f "$d/exit-$n" ]; then exit "$(/bin/cat "$d/exit-$n")"; fi
exit 0
"#,
        stub = stub.display(),
        claude = claude_json.display(),
        kept = sb.kept_copy(".claude.json").display(),
    );
    write_script(&sb.bin.join("claude"), script.as_bytes());
    stub
}

#[derive(Clone, Debug, Default, PartialEq)]
struct CallLog {
    args: Vec<String>,
    pwd: String,
    pwd_env: String,
    path: String,
    traffic: String,
    backup: String,
    kept: String,
}

fn claude_calls(stub: &Path) -> Vec<CallLog> {
    let text = fs::read_to_string(stub.join("log")).unwrap_or_default();
    let mut calls: Vec<CallLog> = Vec::new();
    for line in text.lines() {
        if line.starts_with("call ") {
            calls.push(CallLog::default());
            continue;
        }
        let Some(log) = calls.last_mut() else {
            continue;
        };
        let (key, value) = line.split_once('=').unwrap_or((line, ""));
        match key {
            "arg" => log.args.push(value.to_string()),
            "pwd" => log.pwd = value.to_string(),
            "PWD" => log.pwd_env = value.to_string(),
            "PATH" => log.path = value.to_string(),
            "TRAFFIC" => log.traffic = value.to_string(),
            "backup" => log.backup = value.to_string(),
            "kept" => log.kept = value.to_string(),
            _ => {}
        }
    }
    calls
}

/// The name, the JSON entry, and the scope words of an `add-json` call.
fn add_json(log: &CallLog) -> Option<(String, Value, Vec<String>)> {
    match log.args.as_slice() {
        [mcp, add, name, entry, rest @ ..] if mcp == "mcp" && add == "add-json" => Some((
            name.clone(),
            serde_json::from_str(entry).ok()?,
            rest.to_vec(),
        )),
        _ => None,
    }
}

fn strings(words: &[&str]) -> Vec<String> {
    words.iter().map(|word| word.to_string()).collect()
}

fn stored_user_entry(sb: &Sandbox, name: &str) -> Value {
    fs::read_to_string(sb.home.join(".claude.json"))
        .ok()
        .and_then(|text| serde_json::from_str::<Value>(&text).ok())
        .map(|file| file["mcpServers"][name].clone())
        .unwrap_or_default()
}

fn user_db() -> ServerId {
    server(ClientId::ClaudeCodeUser, "db")
}

fn wrap_one(sb: &Sandbox, id: ServerId) -> Result<WrapReport, String> {
    wrap_request(&Mutex::new(()), &sb.env(), &[id], SECS)
}

/// The text with the sandbox root replaced, so a number in a temp path cannot match.
fn without_root(sb: &Sandbox, text: &str) -> String {
    text.replace(&sb.root.display().to_string(), "<root>")
}

/// Output of exactly `len` bytes whose last line is `last`.
fn output_of_len(len: usize, last: &str) -> Vec<u8> {
    let tail = format!("\n{last}\n");
    let mut output = "w".repeat(len - tail.len()).into_bytes();
    output.extend_from_slice(tail.as_bytes());
    output
}

fn failed_add_json_sandbox(add_json_exit: u8, add_json_stderr: Vec<u8>) -> Sandbox {
    let sb = sandbox();
    sb.put(".claude.json", &claude_text(json!({"db": original_db()})));
    install_claude(
        &sb,
        vec![
            call(Some(claude_text(json!({}))), 0),
            ClaudeCall {
                state: None,
                exit: add_json_exit,
                stderr: add_json_stderr,
            },
            call(Some(claude_text(json!({"db": original_db()}))), 0),
        ],
    );
    sb
}

#[test]
fn a_failed_claude_call_shows_its_last_line_or_why_not() {
    let sb = failed_add_json_sandbox(
        1,
        format!("warming up\nerror: cannot store {SECRET} now\n").into_bytes(),
    );
    let report = wrap_one(&sb, user_db());
    let message = messages(&report);
    assert_eq!(
        outcomes(&report),
        vec![Outcome::Failed],
        "a failed add-json: {report:?}"
    );
    assert!(
        message.contains("error: cannot store [hidden] now") && !message.contains(SECRET),
        "the last line shows with the env value hidden: {message}"
    );

    let sb = failed_add_json_sandbox(1, output_of_len(65_536, "error: the cause line"));
    let report = wrap_one(&sb, user_db());
    assert!(
        messages(&report).contains("error: the cause line"),
        "output of exactly 65,536 bytes shows a line: {}",
        messages(&report)
    );

    let sb = failed_add_json_sandbox(97, output_of_len(65_537, "error: the cause line"));
    let report = wrap_one(&sb, user_db());
    let message = without_root(&sb, &messages(&report));
    assert!(
        message.contains("97")
            && message.contains("too long")
            && !message.contains("error: the cause line"),
        "output of 65,537 bytes shows the exit status and says the output was too long: {message}"
    );
}

mod happy;
mod recovery;
