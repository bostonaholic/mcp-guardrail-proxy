use super::*;

struct JsonWrapCase {
    label: &'static str,
    file: &'static str,
    text: &'static str,
    audit: &'static str,
    expected: &'static str,
    notes: &'static [&'static str],
}

const JSON_WRAP_CASES: [JsonWrapCase; 12] = [
    JsonWrapCase {
        label: "args after command: only the two values change",
        file: CURSOR,
        text: r#"{
  "mcpServers": {
    "s": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-github"],
      "env": {"GITHUB_TOKEN": "ghp_secret"}
    }
  }
}
"#,
        audit: AUDIT,
        expected: r#"{
  "mcpServers": {
    "s": {
      "command": "/Users/me/.cargo/bin/mcp-guardrail-proxy",
      "args": ["proxy","--audit-log","/Users/me/.local/state/mcp-guardrail/audit.jsonl","--","/opt/homebrew/bin/npx","-y","@modelcontextprotocol/server-github"],
      "env": {"GITHUB_TOKEN": "ghp_secret"}
    }
  }
}
"#,
        notes: &[],
    },
    JsonWrapCase {
        label: "args before command: the text before, between, and after keeps its order",
        file: VSCODE_MACOS,
        text: r#"{"servers": {"other": {"command": "uvx"}, "s": {"args": ["serve"], "type": "stdio", "command": "npx"}}}"#,
        audit: AUDIT,
        expected: r#"{"servers": {"other": {"command": "uvx"}, "s": {"args": ["proxy","--audit-log","/Users/me/.local/state/mcp-guardrail/audit.jsonl","--","/opt/homebrew/bin/npx","serve"], "type": "stdio", "command": "/Users/me/.cargo/bin/mcp-guardrail-proxy"}}}"#,
        notes: &[],
    },
    JsonWrapCase {
        label: "no args: one args member goes right after the command value",
        file: WINDSURF,
        text: r#"{"mcpServers": {"s": {"command": "npx", "env": {"A": "1"}}}}"#,
        audit: AUDIT,
        expected: r#"{"mcpServers": {"s": {"command": "/Users/me/.cargo/bin/mcp-guardrail-proxy","args":["proxy","--audit-log","/Users/me/.local/state/mcp-guardrail/audit.jsonl","--","/opt/homebrew/bin/npx"], "env": {"A": "1"}}}}"#,
        notes: &[],
    },
    JsonWrapCase {
        label: "\"args\": []: the upstream is the command alone",
        file: GEMINI,
        text: r#"{"mcpServers": {"s": {"command": "npx", "args": []}}}"#,
        audit: AUDIT,
        expected: r#"{"mcpServers": {"s": {"command": "/Users/me/.cargo/bin/mcp-guardrail-proxy", "args": ["proxy","--audit-log","/Users/me/.local/state/mcp-guardrail/audit.jsonl","--","/opt/homebrew/bin/npx"]}}}"#,
        notes: &[],
    },
    JsonWrapCase {
        label: "INSTALL.md:119 a bare command not on the PATH stays bare",
        file: "Library/Application Support/Claude/claude_desktop_config.json",
        text: r#"{"mcpServers": {"s": {"command": "uvx", "args": ["tool"]}}}"#,
        audit: AUDIT,
        expected: r#"{"mcpServers": {"s": {"command": "/Users/me/.cargo/bin/mcp-guardrail-proxy", "args": ["proxy","--audit-log","/Users/me/.local/state/mcp-guardrail/audit.jsonl","--","uvx","tool"]}}}"#,
        notes: &["not found on PATH"],
    },
    JsonWrapCase {
        label: "INSTALL.md:119 a bare command with PATH in env stays bare",
        file: CURSOR,
        text: r#"{"mcpServers": {"s": {"command": "npx", "env": {"PATH": "/custom/bin"}}}}"#,
        audit: AUDIT,
        expected: r#"{"mcpServers": {"s": {"command": "/Users/me/.cargo/bin/mcp-guardrail-proxy","args":["proxy","--audit-log","/Users/me/.local/state/mcp-guardrail/audit.jsonl","--","npx"], "env": {"PATH": "/custom/bin"}}}}"#,
        notes: &["uses the entry's PATH"],
    },
    JsonWrapCase {
        label: "INSTALL.md:120 a relative command with a full cwd becomes <cwd>/<command>",
        file: CURSOR,
        text: r#"{"mcpServers": {"s": {"command": "bin/server", "args": [], "cwd": "/srv/app"}}}"#,
        audit: AUDIT,
        expected: r#"{"mcpServers": {"s": {"command": "/Users/me/.cargo/bin/mcp-guardrail-proxy", "args": ["proxy","--audit-log","/Users/me/.local/state/mcp-guardrail/audit.jsonl","--","/srv/app/bin/server"], "cwd": "/srv/app"}}}"#,
        notes: &[],
    },
    JsonWrapCase {
        label: "INSTALL.md:120 a relative command with no cwd stays",
        file: CURSOR,
        text: r#"{"mcpServers": {"s": {"command": "./server", "args": []}}}"#,
        audit: AUDIT,
        expected: r#"{"mcpServers": {"s": {"command": "/Users/me/.cargo/bin/mcp-guardrail-proxy", "args": ["proxy","--audit-log","/Users/me/.local/state/mcp-guardrail/audit.jsonl","--","./server"]}}}"#,
        notes: &["relative command"],
    },
    JsonWrapCase {
        label: "INSTALL.md:120 a relative command with a relative cwd stays",
        file: CURSOR,
        text: r#"{"mcpServers": {"s": {"command": "bin/server", "args": [], "cwd": "app"}}}"#,
        audit: AUDIT,
        expected: r#"{"mcpServers": {"s": {"command": "/Users/me/.cargo/bin/mcp-guardrail-proxy", "args": ["proxy","--audit-log","/Users/me/.local/state/mcp-guardrail/audit.jsonl","--","bin/server"], "cwd": "app"}}}"#,
        notes: &["relative command"],
    },
    JsonWrapCase {
        label: "INSTALL.md:127 an arg that names the proxy adds its note",
        file: CURSOR,
        text: r#"{"mcpServers": {"s": {"command": "env", "args": ["/usr/local/bin/mcp-guardrail-proxy", "serve"]}}}"#,
        audit: AUDIT,
        expected: r#"{"mcpServers": {"s": {"command": "/Users/me/.cargo/bin/mcp-guardrail-proxy", "args": ["proxy","--audit-log","/Users/me/.local/state/mcp-guardrail/audit.jsonl","--","/usr/bin/env","/usr/local/bin/mcp-guardrail-proxy","serve"]}}}"#,
        notes: &["an arg names mcp-guardrail-proxy"],
    },
    JsonWrapCase {
        label: "a resolved upstream path that is not UTF-8 stays bare",
        file: CURSOR,
        text: r#"{"mcpServers": {"s": {"command": "weird", "args": []}}}"#,
        audit: AUDIT,
        expected: r#"{"mcpServers": {"s": {"command": "/Users/me/.cargo/bin/mcp-guardrail-proxy", "args": ["proxy","--audit-log","/Users/me/.local/state/mcp-guardrail/audit.jsonl","--","weird"]}}}"#,
        notes: &["not found on PATH"],
    },
    JsonWrapCase {
        label: "an audit log path with a quote, a backslash, a space, and non-ASCII text comes out JSON-escaped",
        file: CURSOR,
        text: r#"{"mcpServers": {"s": {"command": "npx", "args": []}}}"#,
        audit: "/Users/me/logs \"q\" \\b/sp é/audit.jsonl",
        expected: r#"{"mcpServers": {"s": {"command": "/Users/me/.cargo/bin/mcp-guardrail-proxy", "args": ["proxy","--audit-log","/Users/me/logs \"q\" \\b/sp é/audit.jsonl","--","/opt/homebrew/bin/npx"]}}}"#,
        notes: &[],
    },
];

#[test]
fn each_wrappable_json_entry_becomes_the_step_6_entry() {
    for case in JSON_WRAP_CASES {
        let file = table_file(Platform::MacOs, case.file);
        let wrapped = checked_new_text(&file, case.text, "s", BIN, case.audit, &login_lookup)
            .map_err(|error| format!("{error:?}"));
        let expected_notes: Vec<String> = case.notes.iter().map(|note| note.to_string()).collect();
        assert_eq!(
            wrapped,
            Ok(NewText {
                text: case.expected.to_string(),
                notes: expected_notes,
            }),
            "{}: the whole new file text and the notes",
            case.label
        );
        let rescan = scan_text(&file, case.expected, &project_folder_exists);
        assert_eq!(
            rescan.wrapped, 1,
            "{}: the new entry classifies already wrapped",
            case.label
        );
    }
}

struct CodexWrapCase {
    label: &'static str,
    text: &'static str,
    audit: &'static str,
    expected: &'static str,
}

const CODEX_WRAP_CASES: [CodexWrapCase; 6] = [
    CodexWrapCase {
        label: "a table with args: only command and args change",
        text: "# Codex config\nmodel = \"o3\"\n\n[mcp_servers.files]\ncommand = \"npx\"\nargs = [\"-y\", \"@scope/files\"]\ncwd = \"/w\"\n",
        audit: AUDIT,
        expected: "# Codex config\nmodel = \"o3\"\n\n[mcp_servers.files]\ncommand = \"/Users/me/.cargo/bin/mcp-guardrail-proxy\"\nargs = [\"proxy\", \"--audit-log\", \"/Users/me/.local/state/mcp-guardrail/audit.jsonl\", \"--\", \"/opt/homebrew/bin/npx\", \"-y\", \"@scope/files\"]\ncwd = \"/w\"\n",
    },
    CodexWrapCase {
        label: "a table with no args: args goes at the end of the table",
        text: "[mcp_servers.files]\ncommand = \"npx\"\ncwd = \"/w\"\n\n[mcp_servers.other]\ncommand = \"uvx\"\n",
        audit: AUDIT,
        expected: "[mcp_servers.files]\ncommand = \"/Users/me/.cargo/bin/mcp-guardrail-proxy\"\ncwd = \"/w\"\nargs = [\"proxy\", \"--audit-log\", \"/Users/me/.local/state/mcp-guardrail/audit.jsonl\", \"--\", \"/opt/homebrew/bin/npx\"]\n\n[mcp_servers.other]\ncommand = \"uvx\"\n",
    },
    CodexWrapCase {
        label: "a comment after command stays",
        text: "[mcp_servers.files]\ncommand = \"npx\"  # the runner\nargs = [\"-y\"]\n",
        audit: AUDIT,
        expected: "[mcp_servers.files]\ncommand = \"/Users/me/.cargo/bin/mcp-guardrail-proxy\"  # the runner\nargs = [\"proxy\", \"--audit-log\", \"/Users/me/.local/state/mcp-guardrail/audit.jsonl\", \"--\", \"/opt/homebrew/bin/npx\", \"-y\"]\n",
    },
    CodexWrapCase {
        label: "an [mcp_servers.<name>.env] subtable stays",
        text: "[mcp_servers.files]\ncommand = \"npx\"\nargs = [\"-y\"]\n\n[mcp_servers.files.env]\nTOKEN = \"t-123\"\n",
        audit: AUDIT,
        expected: "[mcp_servers.files]\ncommand = \"/Users/me/.cargo/bin/mcp-guardrail-proxy\"\nargs = [\"proxy\", \"--audit-log\", \"/Users/me/.local/state/mcp-guardrail/audit.jsonl\", \"--\", \"/opt/homebrew/bin/npx\", \"-y\"]\n\n[mcp_servers.files.env]\nTOKEN = \"t-123\"\n",
    },
    CodexWrapCase {
        label: "a file with no final line end gains one",
        text: "[mcp_servers.files]\ncommand = \"npx\"\nargs = [\"-y\"]",
        audit: AUDIT,
        expected: "[mcp_servers.files]\ncommand = \"/Users/me/.cargo/bin/mcp-guardrail-proxy\"\nargs = [\"proxy\", \"--audit-log\", \"/Users/me/.local/state/mcp-guardrail/audit.jsonl\", \"--\", \"/opt/homebrew/bin/npx\", \"-y\"]\n",
    },
    CodexWrapCase {
        label: "INSTALL.md:184 a value with a quote and a backslash is an escaped basic string",
        text: "[mcp_servers.files]\ncommand = \"npx\"\nargs = []\n",
        audit: "/Users/me/logs \"q\" \\b/audit.jsonl",
        expected: "[mcp_servers.files]\ncommand = \"/Users/me/.cargo/bin/mcp-guardrail-proxy\"\nargs = [\"proxy\", \"--audit-log\", \"/Users/me/logs \\\"q\\\" \\\\b/audit.jsonl\", \"--\", \"/opt/homebrew/bin/npx\"]\n",
    },
];

#[test]
fn each_wrappable_codex_entry_becomes_the_step_6_entry() {
    let file = table_file(Platform::MacOs, CODEX);
    for case in CODEX_WRAP_CASES {
        let wrapped = checked_new_text(&file, case.text, "files", BIN, case.audit, &login_lookup)
            .map(|new| new.text)
            .map_err(|error| format!("{error:?}"));
        assert_eq!(
            wrapped,
            Ok(case.expected.to_string()),
            "{}: the whole new file text",
            case.label
        );
        let rescan = scan_text(&file, case.expected, &project_folder_exists);
        assert_eq!(
            rescan.wrapped, 1,
            "{}: the new table classifies already wrapped",
            case.label
        );
    }
}
