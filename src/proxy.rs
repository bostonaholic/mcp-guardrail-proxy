//! The stdio interceptor: judges each host frame, audits it, and only then forwards it upstream.

mod session;

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

use crate::control_plane::{ApprovalBroker, ApprovalOutcome, ApprovalRequest, AuditSink};
use crate::machines::call::{CallEvent, CallPhase};
use crate::policy::{Evaluation, PolicyEngine};
use crate::protocol::{
    FrameError, GuardrailErrorData, INVALID_PARAMS_CODE, INVALID_REQUEST_CODE, JsonRpcMessage,
    JsonRpcRequest, JsonRpcResponse, McpCall, RequestId, Severity, classify_call, encode_frame,
    guardrail_error_response, parse_error_response, parse_frame, protocol_error_response,
};
use crate::taint::SessionTaintState;
use crate::telemetry::{
    AuditEventKind, SecurityAuditEvent, SharedLineWriter, emit_event, redacted_event_value,
};

pub(crate) use session::read_capped_line;
pub use session::{run_proxy_with_io, run_stdio_proxy};

/// The longest host frame or child stdout line, excluding its `\n`; longer lines get `-32600`.
pub const MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;
/// The longest child stderr line relayed whole; longer lines are split into lines of this size.
pub const MAX_STDERR_LINE_BYTES: usize = 64 * 1024;
/// How long the relays may keep reading child output after the child exits.
pub const PIPE_DRAIN_GRACE: Duration = Duration::from_secs(1);

/// How long a child may run after its stdin closes before the proxy kills it.
pub(crate) const CHILD_EXIT_GRACE: Duration = Duration::from_secs(5);
/// Lines waiting for host output; a full queue stalls the producers instead of growing memory.
const WRITER_QUEUE_LINES: usize = 64;
const TOOLS_CALL_METHOD: &str = "tools/call";
const RESOURCES_READ_METHOD: &str = "resources/read";
/// The rule id reported when an audit event cannot be recorded; policy files may not use it.
const AUDIT_SINK_FAILURE_RULE_ID: &str = "audit-sink-failure";
const AUDIT_FALLBACK_PREFIX: &str = "audit-fallback: ";
const PIPE_STILL_OPEN_DIAGNOSTIC: &str = "mcp-guardrail-proxy: child pipe still open after exit";

/// Everything one proxy session needs.
pub struct ProxyConfig {
    /// The id stamped on every audit event and approval request.
    pub session_id: String,
    /// The upstream server's program and arguments; must not be empty.
    pub upstream_command: Vec<String>,
    /// The policy that judges each evaluated call.
    pub engine: PolicyEngine,
    /// Where audit events go; a failed emit blocks the call.
    pub audit_sink: Box<dyn AuditSink>,
    /// Who decides calls that require approval.
    pub approval_broker: Box<dyn ApprovalBroker>,
    /// The proxy's stderr: child stderr lines, `audit-fallback:` lines, and diagnostics.
    pub stderr: SharedLineWriter,
}

/// Why a proxy session failed.
#[derive(Debug, thiserror::Error)]
pub enum ProxyError {
    /// The upstream command could not be started; the message names the program.
    #[error("failed to start the upstream command: {0}")]
    Spawn(std::io::Error),
    /// Host input or host output failed.
    #[error("proxy I/O failed: {0}")]
    Io(#[from] std::io::Error),
    /// A write to the child's stdin failed; holds the child's exit code, `None` after a signal.
    #[error("the upstream server stopped accepting frames (exit code {0:?})")]
    ChildExited(Option<i32>),
}

/// What happens to one host line.
#[derive(Debug)]
pub enum Verdict {
    /// Send this re-encoded frame, without a trailing newline, to the child.
    Forward(String),
    /// Answer the host with this response; the child gets nothing.
    Reply(JsonRpcResponse),
}

/// The per-session decision point: policy, approval, audit, and taint for each host frame.
pub struct Interceptor {
    engine: PolicyEngine,
    taint: SessionTaintState,
    sink: Box<dyn AuditSink>,
    broker: Box<dyn ApprovalBroker>,
    stderr: SharedLineWriter,
    session_id: String,
    sequence: u64,
}

impl Interceptor {
    /// A clean session; `stderr` receives the `audit-fallback:` line when the sink fails.
    pub fn new(
        session_id: String,
        engine: PolicyEngine,
        audit_sink: Box<dyn AuditSink>,
        approval_broker: Box<dyn ApprovalBroker>,
        stderr: SharedLineWriter,
    ) -> Self {
        Self {
            engine,
            taint: SessionTaintState::new(),
            sink: audit_sink,
            broker: approval_broker,
            stderr,
            session_id,
            sequence: 0,
        }
    }

    /// Judges one host line, without its `\n`.
    ///
    /// Only a `tools/call` or `resources/read` request is evaluated and audited; the audit
    /// event is recorded, and taint updated, before a forward is returned. Any other valid
    /// frame is forwarded re-encoded, so the child sees exactly the values the policy saw.
    pub fn handle_host_line(&mut self, line: &str) -> Verdict {
        let message = match parse_frame(line) {
            Ok(message) => message,
            Err(FrameError::InvalidJson(detail)) => {
                return Verdict::Reply(parse_error_response(&detail));
            }
            Err(FrameError::NotJsonRpc(detail)) => {
                return Verdict::Reply(invalid_request(&detail));
            }
        };
        let request = match &message {
            JsonRpcMessage::Request(request) if is_evaluated(&request.method) => request,
            JsonRpcMessage::Notification(notification) if is_evaluated(&notification.method) => {
                return Verdict::Reply(unaddressed_call());
            }
            _ => return Verdict::Forward(encode_frame(&message)),
        };
        if request.id == RequestId::Null {
            return Verdict::Reply(unaddressed_call());
        }
        let Some(call) = classify_call(request) else {
            return Verdict::Reply(protocol_error_response(
                request.id.clone(),
                INVALID_PARAMS_CODE,
                &format!(
                    "{} needs a string `{}` parameter",
                    request.method,
                    required_param(request)
                ),
            ));
        };
        match self.judge_call(&request.method, &call) {
            Ok(()) => Verdict::Forward(encode_frame(&message)),
            Err(data) => Verdict::Reply(guardrail_error_response(request.id.clone(), data)),
        }
    }

    /// Evaluates, audits, and records one call; `Err` carries the error the host gets.
    fn judge_call(&mut self, method: &str, call: &McpCall) -> Result<(), GuardrailErrorData> {
        self.sequence += 1;
        let sequence = self.sequence;
        let evaluation = self.engine.evaluate(call, &self.taint);
        let taint_chain = self.taint.taint_chain();
        let mut phase = CallPhase::Received.on(CallEvent::PolicyRuled(evaluation.decision));
        let mut reason = evaluation.reason.clone();
        if phase == CallPhase::AwaitingBroker {
            let answer = self.ask_broker(&evaluation, call, &taint_chain);
            if answer == ApprovalOutcome::Denied {
                reason = format!("approval denied: {reason}");
            }
            phase = phase.on(CallEvent::BrokerAnswered(answer));
        }
        let ruling = phase.ruling();
        let event = SecurityAuditEvent {
            event: AuditEventKind::McpGuardrailAudit,
            timestamp_ms: unix_millis(),
            session_id: self.session_id.clone(),
            sequence,
            method: method.to_string(),
            tool_name: call.tool_name().to_string(),
            decision: ruling.decision,
            rule_id: evaluation.rule_id.clone(),
            severity: evaluation.severity,
            reason,
            taint_level: self.taint.level(),
            taint_chain,
            forwarded: ruling.forward,
            latency_us: evaluation.latency_us,
            arguments: audited_arguments(call),
        };
        let emitted = emit_event(&*self.sink, &event);
        let settled = phase.on(if emitted.is_ok() {
            CallEvent::AuditRecorded
        } else {
            CallEvent::AuditFailed
        });
        if let Err(error) = emitted {
            let fallback = if ruling.forward {
                SecurityAuditEvent {
                    decision: settled.ruling().decision,
                    forwarded: settled.ruling().forward,
                    rule_id: AUDIT_SINK_FAILURE_RULE_ID.to_string(),
                    severity: Severity::Critical,
                    reason: format!("audit sink failed: {error}"),
                    ..event
                }
            } else {
                event
            };
            self.write_audit_fallback(&fallback);
            return Err(error_data(fallback));
        }
        if !settled.ruling().forward {
            return Err(error_data(event));
        }
        self.taint.record_forwarded(
            sequence,
            call.tool_name(),
            evaluation.category,
            resource_uri(call),
        );
        Ok(())
    }

    /// Puts a call that requires approval to the broker.
    fn ask_broker(
        &self,
        evaluation: &Evaluation,
        call: &McpCall,
        taint_chain: &[String],
    ) -> ApprovalOutcome {
        self.broker.request_approval(&ApprovalRequest {
            session_id: self.session_id.clone(),
            rule_id: evaluation.rule_id.clone(),
            tool_name: call.tool_name().to_string(),
            reason: evaluation.reason.clone(),
            taint_chain: taint_chain.to_vec(),
        })
    }

    /// Records on stderr the event of a call whose audit emit failed.
    fn write_audit_fallback(&self, event: &SecurityAuditEvent) {
        let line = format!("{AUDIT_FALLBACK_PREFIX}{}", redacted_event_value(event));
        // The host still gets the error reply; a broken stderr has nowhere left to report to.
        let _ = self.stderr.write_line(line.as_bytes());
    }
}

/// Whether policy evaluates `method`; every other method is relayed.
fn is_evaluated(method: &str) -> bool {
    method == TOOLS_CALL_METHOD || method == RESOURCES_READ_METHOD
}

/// The parameter that `classify_call` needs for an evaluated method.
fn required_param(request: &JsonRpcRequest) -> &'static str {
    if request.method == TOOLS_CALL_METHOD {
        "name"
    } else {
        "uri"
    }
}

fn invalid_request(detail: &str) -> JsonRpcResponse {
    protocol_error_response(RequestId::Null, INVALID_REQUEST_CODE, detail)
}

/// The reply to an evaluated method sent without a usable id; a server may still run a notification.
fn unaddressed_call() -> JsonRpcResponse {
    invalid_request("evaluated methods need a request id")
}

fn error_data(event: SecurityAuditEvent) -> GuardrailErrorData {
    GuardrailErrorData {
        rule_id: event.rule_id,
        decision: event.decision,
        severity: event.severity,
        reason: event.reason,
        taint_chain: event.taint_chain,
    }
}

fn audited_arguments(call: &McpCall) -> Value {
    match call {
        McpCall::ToolCall { arguments, .. } => arguments.clone(),
        McpCall::ResourceRead { uri } => json!({ "uri": uri }),
    }
}

fn resource_uri(call: &McpCall) -> Option<String> {
    match call {
        McpCall::ToolCall { .. } => None,
        McpCall::ResourceRead { uri } => Some(uri.clone()),
    }
}

fn unix_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        })
}

#[cfg(test)]
mod tests;
