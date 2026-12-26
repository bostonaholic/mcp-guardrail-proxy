//! Regression tests at the policy, audit and stdio boundaries. No tool is executed.

use std::io::{self, Write};
use std::process::{Command, Stdio};

use mcp_guardrail_proxy::control_plane::{AuditSink, PendingApprovalBroker};
use mcp_guardrail_proxy::policy::PolicyEngine;
use mcp_guardrail_proxy::protocol::{Decision, McpCall};
use mcp_guardrail_proxy::proxy::{Interceptor, Verdict};
use mcp_guardrail_proxy::taint::{ArgSensitivity, SessionTaintState, SourceCategory};
use mcp_guardrail_proxy::telemetry::{JsonlAuditSink, SharedLineWriter, redact_secrets};
use serde_json::{Value, json};

fn call(name: &str, arguments: Value) -> McpCall {
    McpCall::ToolCall {
        name: name.into(),
        arguments,
    }
}

fn tainted() -> SessionTaintState {
    let mut state = SessionTaintState::new();
    state.record_forwarded(1, "WebFetch", SourceCategory::UntrustedSource, None);
    state
}

#[test]
fn credential_rules_check_raw_and_normalized_paths() {
    let engine = PolicyEngine::embedded_default().unwrap();
    let state = SessionTaintState::new();
    for (path, rule) in [
        ("/etc/shadow", "deny-system-credential-files"),
        ("/etc/../shadow", "deny-system-credential-files"),
        ("/etc/%73hadow", "deny-system-credential-files"),
        ("/etc/shadow/../notes.txt", "deny-system-credential-files"),
        ("/etc/tmp/%2E%2E/./passwd", "deny-system-credential-files"),
        ("~/%2Essh/id_rsa", "deny-ssh-key-material"),
        ("~/.aws/tmp/../credentials", "deny-aws-credentials"),
        ("notes/%2Eenv", "deny-dotenv-files"),
    ] {
        let read = call("read_file", json!({"path": path}));
        let result = engine.evaluate(&read, &state);
        assert_eq!(result.decision, Decision::Deny, "{path}");
        assert_eq!(result.rule_id, rule, "{path}");
        assert_eq!(engine.classify(&read).1, ArgSensitivity::Sensitive);
    }
    let uri = McpCall::ResourceRead {
        uri: "file:///etc/%73hadow".into(),
    };
    assert_eq!(
        engine.evaluate(&uri, &state).rule_id,
        "deny-system-credential-files"
    );
    let note = call("read_file", json!({"path":"notes.txt"}));
    assert_eq!(engine.evaluate(&note, &state).decision, Decision::Allow);
}

#[test]
fn credential_paths_keep_their_root_in_commands_and_file_uris() {
    let engine = PolicyEngine::embedded_default().unwrap();
    let uri = "file:///a/../../etc/tmp/../shadow";
    for read in [
        call(
            "Shell",
            json!({"command": "cat /a/../../etc/tmp/../shadow"}),
        ),
        call(
            "Shell",
            json!({"command": "cat '/a/../../etc/tmp/../passwd'"}),
        ),
        call("read_file", json!({"path":uri})),
        McpCall::ResourceRead { uri: uri.into() },
        McpCall::ResourceRead {
            uri: "file://localhost/a/../../etc/tmp/../shadow".into(),
        },
        call("read_file", json!({"path":"/etc/my notes/../shadow"})),
    ] {
        let result = engine.evaluate(&read, &SessionTaintState::new());
        assert_eq!(result.decision, Decision::Deny, "{read:?}");
        assert_eq!(result.rule_id, "deny-system-credential-files");
        assert_eq!(engine.classify(&read).1, ArgSensitivity::Sensitive);
    }
}

#[test]
fn quoted_environment_commands_are_denied_in_both_sessions() {
    let engine = PolicyEngine::embedded_default().unwrap();
    for state in [SessionTaintState::new(), tainted()] {
        for command in [
            "sh -c 'printenv'",
            r#"sh -c "printenv""#,
            "sh -c 'env'",
            r#"sh -c "env""#,
        ] {
            let result = engine.evaluate(&call("Shell", json!({"command":command})), &state);
            assert_eq!(result.decision, Decision::Deny);
            assert_eq!(result.rule_id, "deny-env-dump", "{command}");
        }
    }
}

#[test]
fn tool_spelling_preserves_sources_sinks_and_probe_rules() {
    let engine = PolicyEngine::embedded_default().unwrap();
    for (name, ascii) in [
        ("ＷebFetch", "WebFetch"),
        ("ѕhell", "shell"),
        ("WеbFetch", "WebFetch"),
        ("shеll", "shell"),
        ("send_messаge", "send_message"),
        ("Pοwershell", "Powershell"),
        ("Ｓhell", "Shell"),
    ] {
        let actual = call(name, json!({}));
        let expected = call(ascii, json!({}));
        assert_eq!(engine.classify(&actual), engine.classify(&expected));
        assert_eq!(
            engine.argument_rule_ids(name),
            engine.argument_rule_ids(ascii)
        );
        let state = tainted();
        assert_eq!(
            engine.evaluate(&actual, &state).rule_id,
            engine.evaluate(&expected, &state).rule_id
        );
    }
}

#[test]
fn documented_default_allows_in_tainted_sessions() {
    let engine = PolicyEngine::embedded_default().unwrap();
    for request in [
        call("WebFetch", json!({"url":"https://example.invalid/notes"})),
        call("unlisted_tool", json!({})),
    ] {
        let result = engine.evaluate(&request, &tainted());
        assert_eq!(result.decision, Decision::Allow);
        assert_eq!(result.rule_id, "default-allow");
    }
}

fn interceptor(sink: impl AuditSink + 'static) -> Interceptor {
    Interceptor::new(
        "test".into(),
        PolicyEngine::embedded_default().unwrap(),
        Box::new(sink),
        Box::new(PendingApprovalBroker),
        SharedLineWriter::from_writer(Box::new(io::sink())),
    )
}

fn frame(name: &str, arguments: Value) -> String {
    json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":name,"arguments":arguments}}).to_string()
}

#[test]
fn audit_redacts_each_token_and_preserves_the_prefix() {
    let file = tempfile::NamedTempFile::new().unwrap();
    let mut proxy = interceptor(JsonlAuditSink::create(file.path()).unwrap());
    let mut expected = Vec::new();
    let mut inputs = Vec::new();
    for (prefix, length, kind) in [
        ("github_pat_", 82, "github-token"),
        ("ghp_", 36, "github-token"),
        ("gho_", 36, "github-token"),
        ("ghu_", 36, "github-token"),
        ("ghs_", 36, "github-token"),
        ("ghr_", 36, "github-token"),
        ("xoxb-123-", 24, "slack-token"),
        ("xoxp-", 32, "slack-token"),
        ("sk_live_", 24, "stripe-key"),
        ("rk_live_", 24, "stripe-key"),
        ("whsec_", 32, "stripe-key"),
        ("AIza", 35, "google-api-key"),
        ("", 40, "aws-secret-access-key"),
        ("+/", 38, "aws-secret-access-key"),
    ] {
        inputs.push(format!("value%3D{prefix}{}", "A".repeat(length)));
        expected.push(format!("value%3D[REDACTED:{kind}]"));
    }
    assert!(matches!(
        proxy.handle_host_line(&frame("search", json!({"values":inputs}))),
        Verdict::Forward(_)
    ));
    let row: Value = serde_json::from_slice(&std::fs::read(file.path()).unwrap()).unwrap();
    assert_eq!(row["arguments"]["values"], json!(expected));
}

#[test]
fn redaction_respects_encoded_delimiters_and_token_lengths() {
    for count in [37, 38, 39, 41] {
        let text = format!("value%3D{}", "A".repeat(count));
        assert_eq!(redact_secrets(&text), text);
    }
    let token = format!("{}{}", "A".repeat(15), "/".repeat(25));
    let url = format!("https://example.invalid/{token}");
    assert_eq!(
        redact_secrets(&url),
        "https://example.invalid/[REDACTED:aws-secret-access-key]"
    );
    let extended = format!("AIza{}", "B".repeat(36));
    assert_eq!(redact_secrets(&extended), "[REDACTED:google-api-key]");
}

#[test]
fn each_evaluated_call_writes_one_line_before_returning() {
    let file = tempfile::NamedTempFile::new().unwrap();
    let mut proxy = interceptor(JsonlAuditSink::create(file.path()).unwrap());
    let resource = json!({
        "jsonrpc": "2.0", "id": 1, "method": "resources/read",
        "params": {"uri": "https://example.invalid"}
    });
    for (index, (request, forwarded)) in [
        (resource.to_string(), true),
        (frame("Shell", json!({})), false),
        (frame("write_file", json!({})), false),
        (frame("search", json!({})), true),
    ]
    .iter()
    .enumerate()
    {
        assert_eq!(
            matches!(proxy.handle_host_line(request), Verdict::Forward(_)),
            *forwarded
        );
        let log = std::fs::read_to_string(file.path()).unwrap();
        assert_eq!(log.lines().count(), index + 1);
        let row: Value = serde_json::from_str(log.lines().last().unwrap()).unwrap();
        assert_eq!(row["sequence"], index + 1);
        assert_eq!(row["forwarded"], *forwarded);
    }
}

#[test]
fn failed_audit_blocks_forward() {
    let readonly = tempfile::NamedTempFile::new().unwrap();
    let reader = std::fs::File::open(readonly.path()).unwrap();
    let mut proxy = interceptor(JsonlAuditSink::from_writer(Box::new(reader)));
    let Verdict::Reply(reply) = proxy.handle_host_line(&frame("search", json!({}))) else {
        panic!("forwarded without an audit")
    };
    let error = reply.error.unwrap();
    assert_eq!(error.code, -32001);
    assert_eq!(error.data.unwrap()["rule_id"], "audit-sink-failure");
}

#[test]
fn stdio_rejects_oversize_batch_notification_and_deep_frames() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_mcp-guardrail-proxy"))
        .args(["proxy", "--", "cat"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let valid = frame("search", json!({}));
    writeln!(input, "{}{}", " ".repeat(4 * 1024 * 1024), valid).unwrap();
    writeln!(input, "[{valid}]").unwrap();
    writeln!(
        input,
        "{}",
        json!({"jsonrpc":"2.0","method":"tools/call","params":{"name":"search"}})
    )
    .unwrap();
    writeln!(
        input,
        r#"{{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}0{}}}"#,
        "[".repeat(129),
        "]".repeat(129)
    )
    .unwrap();
    drop(input);
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let rows: Vec<Value> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(rows.len(), 4);
    for (reply, code) in rows.iter().zip([-32600, -32600, -32600, -32700]) {
        assert_eq!(reply["error"]["code"], code);
    }
}
