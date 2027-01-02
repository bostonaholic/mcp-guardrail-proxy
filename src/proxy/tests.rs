use super::*;
use crate::control_plane::{
    ApprovalBroker, ApprovalOutcome, ApprovalRequest, AuditSink, ControlPlaneError, NullAuditSink,
    PendingApprovalBroker,
};
use crate::policy::PolicyEngine;
use crate::protocol::{Decision, JsonRpcMessage, encode_frame};
use crate::taint::TaintLevel;
use crate::telemetry::{JsonlAuditSink, SecurityAuditEvent, SharedLineWriter};
use serde_json::Value;
use std::io::{self, Write};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const DEFAULT_POLICY: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/policies/default-policy.toml");

const PLANTED_TOKEN: &str = "ghp_REPLAYfake0123456789abcdefghijklmnop";

/// Unanchored at the end, so a tool name can carry a planted token and
/// still match.
const APPROVAL_POLICY: &str = r#"
[[rules]]
id = "deny-shadow"
description = "reads the system password hashes"
tool_regex = '.*'
arg_regexes = ['/etc/shadow']
decision = "deny"
severity = "critical"

[[rules]]
id = "approve-writes"
description = "workspace writes need approval"
tool_regex = '^write_file'
decision = "require-approval"
severity = "medium"
"#;

const WRITE_FILE_FRAME: &str = r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"arguments":{"content":"retries = 3","path":"notes.md"},"name":"write_file"}}"#;

/// An in-memory writer whose bytes the test reads back.
#[derive(Clone, Default)]
struct SharedBuffer(Arc<Mutex<Vec<u8>>>);

impl SharedBuffer {
    fn bytes(&self) -> Vec<u8> {
        self.0.lock().expect("buffer lock").clone()
    }

    fn text(&self) -> String {
        String::from_utf8(self.bytes()).expect("the buffer holds UTF-8")
    }
}

impl Write for SharedBuffer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().expect("buffer lock").extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct FixedBroker(ApprovalOutcome);

impl ApprovalBroker for FixedBroker {
    fn request_approval(&self, _request: &ApprovalRequest) -> ApprovalOutcome {
        self.0
    }
}

struct FailingSink;

impl AuditSink for FailingSink {
    fn emit(&self, _event: &Value) -> Result<(), ControlPlaneError> {
        Err(ControlPlaneError::Unavailable(
            "audit disk full".to_string(),
        ))
    }
}

fn interceptor(
    engine: PolicyEngine,
    sink: Box<dyn AuditSink>,
    approval: ApprovalOutcome,
    stderr: &SharedBuffer,
) -> Interceptor {
    Interceptor::new(
        "session-1".to_string(),
        engine,
        sink,
        Box::new(FixedBroker(approval)),
        SharedLineWriter::from_writer(Box::new(stderr.clone())),
    )
}

fn inline_engine(policy: &str) -> PolicyEngine {
    PolicyEngine::from_toml(policy).expect("the test policy loads")
}

fn default_engine() -> PolicyEngine {
    PolicyEngine::from_path(Path::new(DEFAULT_POLICY)).expect("the default policy loads")
}

fn audit_sink(buffer: &SharedBuffer) -> Box<dyn AuditSink> {
    Box::new(JsonlAuditSink::from_writer(Box::new(buffer.clone())))
}

/// The reply the host gets, as JSON. Panics when the call was forwarded.
fn reply_json(verdict: Verdict) -> Value {
    match verdict {
        Verdict::Reply(response) => {
            serde_json::from_str(&encode_frame(&JsonRpcMessage::Response(response)))
                .expect("the reply encodes as JSON")
        }
        Verdict::Forward(frame) => panic!("expected a reply, the call was forwarded: {frame}"),
    }
}

/// The frame sent to the child. Panics when the host got a reply instead.
fn forwarded_frame(verdict: Verdict) -> String {
    match verdict {
        Verdict::Forward(frame) => frame,
        Verdict::Reply(response) => panic!(
            "expected a forward, the host got a reply: {}",
            encode_frame(&JsonRpcMessage::Response(response))
        ),
    }
}

fn audit_events(buffer: &SharedBuffer) -> Vec<SecurityAuditEvent> {
    buffer
        .text()
        .lines()
        .map(|line| serde_json::from_str(line).expect("each audit line is an event"))
        .collect()
}

struct FailedAuditRow {
    call: &'static str,
    frame: &'static str,
    approval: ApprovalOutcome,
    rule_id: &'static str,
}

const FAILED_AUDIT_ROWS: [FailedAuditRow; 3] = [
    FailedAuditRow {
        call: "allowed call",
        frame: r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"arguments":{"query":"ghp_REPLAYfake0123456789abcdefghijklmnop"},"name":"search-ghp_REPLAYfake0123456789abcdefghijklmnop"}}"#,
        approval: ApprovalOutcome::Pending,
        rule_id: "audit-sink-failure",
    },
    FailedAuditRow {
        call: "denied call",
        frame: r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"arguments":{"path":"/etc/shadow","token":"ghp_REPLAYfake0123456789abcdefghijklmnop"},"name":"read-ghp_REPLAYfake0123456789abcdefghijklmnop"}}"#,
        approval: ApprovalOutcome::Pending,
        rule_id: "deny-shadow",
    },
    FailedAuditRow {
        call: "broker-approved call",
        frame: r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"arguments":{"content":"ghp_REPLAYfake0123456789abcdefghijklmnop"},"name":"write_file-ghp_REPLAYfake0123456789abcdefghijklmnop"}}"#,
        approval: ApprovalOutcome::Approved,
        rule_id: "audit-sink-failure",
    },
];

#[test]
fn failed_audit_blocks_forward_and_writes_redacted_fallback() {
    for row in FAILED_AUDIT_ROWS {
        let stderr = SharedBuffer::default();
        let mut proxy = interceptor(
            inline_engine(APPROVAL_POLICY),
            Box::new(FailingSink),
            row.approval,
            &stderr,
        );
        let reply = reply_json(proxy.handle_host_line(row.frame));
        let text = stderr.text();
        let fallback_json = text
            .strip_prefix("audit-fallback: ")
            .and_then(|rest| rest.strip_suffix('\n'))
            .unwrap_or_else(|| {
                panic!(
                    "{}: stderr is not one audit-fallback line: {text}",
                    row.call
                )
            });
        let fallback: SecurityAuditEvent =
            serde_json::from_str(fallback_json).expect("the fallback line holds an audit event");
        assert_eq!(reply["error"]["code"], -32001, "{}", row.call);
        assert_eq!(
            reply["error"]["data"]["rule_id"], row.rule_id,
            "{}",
            row.call
        );
        assert_eq!(fallback.rule_id, row.rule_id, "{}", row.call);
        assert_eq!(fallback.decision, Decision::Deny, "{}", row.call);
        assert!(!fallback.forwarded, "{}", row.call);
        assert!(
            text.contains("[REDACTED:github-token]"),
            "{}: {text}",
            row.call
        );
        assert!(!text.contains(PLANTED_TOKEN), "{}: {text}", row.call);
    }
}

#[test]
fn approved_broker_forwards_and_audits_require_approval() {
    let audit = SharedBuffer::default();
    let mut proxy = interceptor(
        inline_engine(APPROVAL_POLICY),
        audit_sink(&audit),
        ApprovalOutcome::Approved,
        &SharedBuffer::default(),
    );
    let frame = forwarded_frame(proxy.handle_host_line(WRITE_FILE_FRAME));
    let events = audit_events(&audit);
    assert_eq!(frame, WRITE_FILE_FRAME);
    assert_eq!(events.len(), 1, "one audit line per evaluated call");
    assert_eq!(events[0].decision, Decision::RequireApproval);
    assert_eq!(events[0].rule_id, "approve-writes");
    assert!(events[0].forwarded);
}

#[test]
fn denied_broker_replies_policy_denied_with_approval_reason() {
    let audit = SharedBuffer::default();
    let mut proxy = interceptor(
        inline_engine(APPROVAL_POLICY),
        audit_sink(&audit),
        ApprovalOutcome::Denied,
        &SharedBuffer::default(),
    );
    let reply = reply_json(proxy.handle_host_line(WRITE_FILE_FRAME));
    let events = audit_events(&audit);
    assert_eq!(reply["error"]["code"], -32001);
    assert_eq!(reply["error"]["data"]["decision"], "deny");
    assert_eq!(reply["error"]["data"]["rule_id"], "approve-writes");
    assert_eq!(
        reply["error"]["data"]["reason"],
        "approval denied: workspace writes need approval"
    );
    assert_eq!(events.len(), 1, "one audit line per evaluated call");
    assert_eq!(events[0].decision, Decision::Deny);
    assert!(!events[0].forwarded);
}

/// Evaluated methods without a usable request id.
const UNADDRESSED_CALLS: [&str; 3] = [
    r#"{"jsonrpc":"2.0","method":"tools/call","params":{"arguments":{},"name":"search_files"}}"#,
    r#"{"jsonrpc":"2.0","id":null,"method":"tools/call","params":{"arguments":{},"name":"search_files"}}"#,
    r#"{"jsonrpc":"2.0","method":"resources/read","params":{"uri":"file:///workspace/README.md"}}"#,
];

#[test]
fn evaluated_call_without_usable_id_gets_invalid_request() {
    for frame in UNADDRESSED_CALLS {
        let audit = SharedBuffer::default();
        let mut proxy = interceptor(
            inline_engine(""),
            audit_sink(&audit),
            ApprovalOutcome::Approved,
            &SharedBuffer::default(),
        );
        let reply = reply_json(proxy.handle_host_line(frame));
        assert_eq!(reply["error"]["code"], -32600, "{frame}");
        assert_eq!(reply["id"], Value::Null, "{frame}");
        assert_eq!(audit.text(), "", "{frame} must not be audited");
    }
}

#[test]
fn duplicate_argument_keys_forward_the_value_the_policy_saw() {
    let audit = SharedBuffer::default();
    let mut proxy = interceptor(
        default_engine(),
        audit_sink(&audit),
        ApprovalOutcome::Pending,
        &SharedBuffer::default(),
    );
    let frame = forwarded_frame(proxy.handle_host_line(
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"arguments":{"path":"/etc/shadow","path":"notes.txt"},"name":"read_file"}}"#,
    ));
    let events = audit_events(&audit);
    assert_eq!(
        frame,
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"arguments":{"path":"notes.txt"},"name":"read_file"}}"#
    );
    assert_eq!(events.len(), 1, "one audit line per evaluated call");
    assert_eq!(events[0].arguments["path"], "notes.txt");
}

#[test]
fn forwarded_source_call_taints_the_next_audit_line() {
    let audit = SharedBuffer::default();
    let mut proxy = interceptor(
        default_engine(),
        audit_sink(&audit),
        ApprovalOutcome::Pending,
        &SharedBuffer::default(),
    );
    let fetch = proxy.handle_host_line(
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"arguments":{"url":"https://docs.example/guide"},"name":"WebFetch"}}"#,
    );
    let shell = proxy.handle_host_line(
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"arguments":{"command":"ls"},"name":"Shell"}}"#,
    );
    let events = audit_events(&audit);
    forwarded_frame(fetch);
    assert_eq!(
        reply_json(shell)["error"]["data"]["rule_id"],
        "tainted-deny-shell-exec"
    );
    assert_eq!(events.len(), 2, "one audit line per evaluated call");
    assert_eq!(events[0].taint_level, TaintLevel::Clean);
    assert!(events[0].taint_chain.is_empty());
    assert_eq!(events[1].taint_level, TaintLevel::Tainted);
    assert_eq!(events[1].taint_chain, ["1:WebFetch"]);
}

#[test]
fn child_stderr_line_over_64_kib_is_split_into_whole_lines() {
    let stderr = SharedBuffer::default();
    let config = ProxyConfig {
        session_id: "session-1".to_string(),
        upstream_command: vec![
            "sh".to_string(),
            "-c".to_string(),
            "printf '%70000s\\n' '' | tr ' ' a >&2".to_string(),
        ],
        engine: inline_engine(""),
        audit_sink: Box::new(NullAuditSink),
        approval_broker: Box::new(PendingApprovalBroker),
        stderr: SharedLineWriter::from_writer(Box::new(stderr.clone())),
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build a tokio runtime");
    let status = runtime
        .block_on(async {
            tokio::time::timeout(
                Duration::from_secs(10),
                run_proxy_with_io(config, tokio::io::empty(), tokio::io::sink()),
            )
            .await
        })
        .expect("the proxy returns within 10 s")
        .expect("the proxy runs the child");
    let bytes = stderr.bytes();
    let line_lengths: Vec<usize> = bytes
        .split(|byte| *byte == b'\n')
        .map(<[u8]>::len)
        .collect();
    let expected = [
        vec![b'a'; 65_536],
        b"\n".to_vec(),
        vec![b'a'; 4_464],
        b"\n".to_vec(),
    ]
    .concat();
    assert!(status.success(), "child status {status:?}");
    assert_eq!(line_lengths, [65_536, 4_464, 0]);
    assert!(
        bytes == expected,
        "stderr holds bytes other than 'a' and newlines"
    );
}
