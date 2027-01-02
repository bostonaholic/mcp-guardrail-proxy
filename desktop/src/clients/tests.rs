use super::*;
use serde_json::json;
use std::ffi::OsString;
use std::os::unix::ffi::OsStringExt;

const HOME: &str = "/home/me";
const BIN: &str = "/Users/me/.cargo/bin/mcp-guardrail-proxy";
const AUDIT: &str = "/Users/me/.local/state/mcp-guardrail/audit.jsonl";
const HIDDEN_LINE: &str = "The output held a hidden value, so the app does not show it.";

/// The table entry for a path from the `INSTALL.md` client reference, under `HOME`.
fn table_file(platform: Platform, relative: &str) -> ClientFile {
    let home = Path::new(HOME);
    let found = client_files(platform, home)
        .into_iter()
        .find(|file| file.path == home.join(relative));
    assert_eq!(
        found.as_ref().map(|file| file.path.clone()),
        Some(home.join(relative)),
        "INSTALL.md:241-249: the client table lists ~/{relative}"
    );
    found.expect("the assertion above found the file")
}

fn project_folder_exists(path: &Path) -> bool {
    path == Path::new("/projects/here")
}

/// A login PATH that holds `npx` and `env`, and a `weird` whose full path is not UTF-8.
fn login_lookup(name: &str) -> Option<PathBuf> {
    match name {
        "npx" => Some(PathBuf::from("/opt/homebrew/bin/npx")),
        "env" => Some(PathBuf::from("/usr/bin/env")),
        "claude" => Some(PathBuf::from("/opt/homebrew/bin/claude")),
        "weird" => Some(PathBuf::from(OsString::from_vec(
            b"/opt/\xffbin/weird".to_vec(),
        ))),
        _ => None,
    }
}

type Lookup = dyn Fn(&str) -> Option<PathBuf>;

fn no_claude_lookup(_name: &str) -> Option<PathBuf> {
    None
}

fn row_summary(scan: &FileScan) -> Vec<(String, Status)> {
    let mut rows: Vec<(String, Status)> = scan
        .rows
        .iter()
        .map(|row| (row.server.clone(), row.status))
        .collect();
    rows.sort_by(|left, right| left.0.cmp(&right.0));
    rows
}

const CURSOR: &str = ".cursor/mcp.json";
const VSCODE_MACOS: &str = "Library/Application Support/Code/User/mcp.json";
const WINDSURF: &str = ".codeium/windsurf/mcp_config.json";
const GEMINI: &str = ".gemini/settings.json";
const CODEX: &str = ".codex/config.toml";
const CLAUDE_JSON: &str = ".claude.json";

mod claude_and_redaction;
mod status;
mod wrap;
