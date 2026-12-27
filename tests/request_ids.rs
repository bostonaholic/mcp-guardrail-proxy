//! Both evaluated methods must preserve a usable id on refusal and never forward it.

use mcp_guardrail_proxy::control_plane::{NullAuditSink, PendingApprovalBroker};
use mcp_guardrail_proxy::policy::PolicyEngine;
use mcp_guardrail_proxy::protocol::{
    INVALID_PARAMS_CODE, INVALID_REQUEST_CODE, POLICY_DENIED_CODE,
};
use mcp_guardrail_proxy::proxy::{Interceptor, Verdict};
use mcp_guardrail_proxy::telemetry::SharedLineWriter;
use serde_json::{Value, json};

#[test]
fn request_id_boundaries_preserve_policy_and_protocol_errors() {
    let policy = PolicyEngine::from_toml(
        r#"
        [[rules]]
        id = "deny-sample"
        description = "Sample calls are disabled"
        tool_regex = "^(sample|resources/read)$"
        decision = "deny"
        severity = "high"
        "#,
    )
    .unwrap();
    let mut proxy = Interceptor::new(
        "test".into(),
        policy,
        Box::new(NullAuditSink),
        Box::new(PendingApprovalBroker),
        SharedLineWriter::from_writer(Box::new(std::io::sink())),
    );

    for (method, params) in [
        ("tools/call", json!({"name": "sample"})),
        ("resources/read", json!({"uri": "sample:one"})),
    ] {
        for id in [
            json!(i64::MIN),
            json!(0),
            json!(i64::MAX),
            json!(""),
            json!("0"),
            json!("文"),
            Value::Null,
            json!(false),
            json!(1.5),
            json!(i64::MAX as u64 + 1),
            json!([]),
            json!({}),
        ] {
            let usable = id.is_i64() || id.is_string();
            for (input, code) in [
                (&params, POLICY_DENIED_CODE),
                (&json!({}), INVALID_PARAMS_CODE),
            ] {
                let frame = json!({"jsonrpc":"2.0", "method":method, "params":input, "id":id});
                let Verdict::Reply(reply) = proxy.handle_host_line(&frame.to_string()) else {
                    panic!("unexpected forward: {frame}");
                };
                let expected_id = if usable { &id } else { &Value::Null };
                let expected_code = if usable { code } else { INVALID_REQUEST_CODE };
                assert_eq!(
                    serde_json::to_value(reply.id).unwrap(),
                    *expected_id,
                    "{frame}"
                );
                assert_eq!(reply.error.unwrap().code, expected_code, "{frame}");
            }
        }
    }
}
