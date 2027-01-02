//! The MCP client table and the `INSTALL.md` step 5.2 and step 6 rules that the Servers tab
//! mirrors. Pure: no I/O, no UI.

mod edit;
mod redaction;
mod scan;

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

pub use edit::*;
pub use redaction::*;
pub use scan::*;

const PROXY_BINARY: &str = "mcp-guardrail-proxy";
const PROXY_SUFFIX: &str = "/mcp-guardrail-proxy";
const REMOTE_KEYS: [&str; 3] = ["url", "httpUrl", "serverUrl"];
const USER_SCOPE: &str = "user";
const CLAUDE_USER_KEY: &str = "mcpServers";
const CLAUDE_PROJECTS_KEY: &str = "projects";
const CODEX_KEY: &str = "mcp_servers";

/// Server entries by name, as one file's server key holds them.
type Servers = Map<String, Value>;

/// The platform whose client table applies. `Other` gets the Linux table, with no row selectable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Platform {
    MacOs,
    Linux,
    Other,
}

impl Platform {
    /// The platform of a `std::env::consts::OS` value.
    pub fn from_os(os: &str) -> Platform {
        match os {
            "macos" => Platform::MacOs,
            "linux" => Platform::Linux,
            _ => Platform::Other,
        }
    }
}

/// A client of the `INSTALL.md` client reference, by the name the page sends.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub enum ClientId {
    #[serde(rename = "claude_code_user")]
    ClaudeCodeUser,
    #[serde(rename = "claude_code_local")]
    ClaudeCodeLocal,
    #[serde(rename = "codex")]
    Codex,
    #[serde(rename = "claude_desktop")]
    ClaudeDesktop,
    #[serde(rename = "cursor")]
    Cursor,
    #[serde(rename = "vscode")]
    VsCode,
    #[serde(rename = "windsurf")]
    Windsurf,
    #[serde(rename = "gemini_cli")]
    GeminiCli,
}

impl ClientId {
    /// The client name the tab shows.
    pub fn label(self) -> &'static str {
        match self {
            ClientId::ClaudeCodeUser | ClientId::ClaudeCodeLocal => "Claude Code",
            ClientId::Codex => "Codex",
            ClientId::ClaudeDesktop => "Claude Desktop",
            ClientId::Cursor => "Cursor",
            ClientId::VsCode => "VS Code",
            ClientId::Windsurf => "Windsurf",
            ClientId::GeminiCli => "Gemini CLI",
        }
    }
}

/// One server, as the page names it to `wrap_servers`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct ServerId {
    pub client: ClientId,
    pub project: Option<String>,
    pub name: String,
}

/// The step 5.2 statuses and the app-only `unreadable`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum Status {
    #[serde(rename = "already wrapped")]
    AlreadyWrapped,
    #[serde(rename = "remote")]
    Remote,
    #[serde(rename = "disabled")]
    Disabled,
    #[serde(rename = "malformed")]
    Malformed,
    #[serde(rename = "wrappable")]
    Wrappable,
    #[serde(rename = "unreadable")]
    Unreadable,
}

impl Status {
    /// The status as the tab shows it, the same text as its serde name.
    pub fn name(self) -> &'static str {
        match self {
            Status::AlreadyWrapped => "already wrapped",
            Status::Remote => "remote",
            Status::Disabled => "disabled",
            Status::Malformed => "malformed",
            Status::Wrappable => "wrappable",
            Status::Unreadable => "unreadable",
        }
    }
}

/// Where a client file keeps its servers (`INSTALL.md` client reference).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Layout {
    /// `~/.claude.json`: user rows under top-level `mcpServers`, local rows under
    /// `projects.<project path>.mcpServers`.
    ClaudeJson,
    /// `~/.codex/config.toml`: one `[mcp_servers.<name>]` table per server.
    CodexToml,
    /// A JSON file with every server under one top-level key.
    Json { client: ClientId, key: &'static str },
}

/// One config file of the client table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientFile {
    pub path: PathBuf,
    pub layout: Layout,
}

impl ClientFile {
    /// The client of a row that stands for the whole file.
    fn file_client(&self) -> ClientId {
        match self.layout {
            Layout::ClaudeJson => ClientId::ClaudeCodeUser,
            Layout::CodexToml => ClientId::Codex,
            Layout::Json { client, .. } => client,
        }
    }

    fn serves(&self, client: ClientId) -> bool {
        match self.layout {
            Layout::ClaudeJson => {
                matches!(client, ClientId::ClaudeCodeUser | ClientId::ClaudeCodeLocal)
            }
            Layout::CodexToml => client == ClientId::Codex,
            Layout::Json { client: owner, .. } => owner == client,
        }
    }
}

/// The rows of the `INSTALL.md` client reference under `home`, without the plugin row.
pub fn client_files(platform: Platform, home: &Path) -> Vec<ClientFile> {
    let json = |relative: &str, client: ClientId, key: &'static str| ClientFile {
        path: home.join(relative),
        layout: Layout::Json { client, key },
    };
    let vscode = match platform {
        Platform::MacOs => "Library/Application Support/Code/User/mcp.json",
        Platform::Linux | Platform::Other => ".config/Code/User/mcp.json",
    };
    let mut files = vec![
        ClientFile {
            path: home.join(".claude.json"),
            layout: Layout::ClaudeJson,
        },
        ClientFile {
            path: home.join(".codex/config.toml"),
            layout: Layout::CodexToml,
        },
    ];
    if platform == Platform::MacOs {
        files.push(json(
            "Library/Application Support/Claude/claude_desktop_config.json",
            ClientId::ClaudeDesktop,
            "mcpServers",
        ));
    }
    files.extend([
        json(".cursor/mcp.json", ClientId::Cursor, "mcpServers"),
        json(vscode, ClientId::VsCode, "servers"),
        json(
            ".codeium/windsurf/mcp_config.json",
            ClientId::Windsurf,
            "mcpServers",
        ),
        json(".gemini/settings.json", ClientId::GeminiCli, "mcpServers"),
    ]);
    files
}

/// The table file of `client`, or `None` when this platform's table has no such client.
pub fn client_file(platform: Platform, home: &Path, client: ClientId) -> Option<ClientFile> {
    client_files(platform, home)
        .into_iter()
        .find(|file| file.serves(client))
}

/// One row of the Servers tab.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ServerRow {
    pub id: ServerId,
    pub client: String,
    pub scope: String,
    pub file: String,
    pub server: String,
    pub status: Status,
    pub reason: Option<String>,
    pub selectable: bool,
}

/// The row that stands for a whole file the scan cannot list entries from.
pub fn file_row(file: &ClientFile, status: Status, reason: String) -> ServerRow {
    let client = file.file_client();
    ServerRow {
        id: ServerId {
            client,
            project: None,
            name: String::new(),
        },
        client: client.label().to_string(),
        scope: USER_SCOPE.to_string(),
        file: file.path.display().to_string(),
        server: String::new(),
        status,
        reason: Some(reason),
        selectable: false,
    }
}

/// What one file gives the scan: the count of wrapped entries and a row for every other entry.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FileScan {
    pub wrapped: usize,
    pub rows: Vec<ServerRow>,
}

/// A file as one open read saw it. `mode` holds the permission bits only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileState {
    pub bytes: Vec<u8>,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
}

/// What the read after the rename shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Readback {
    /// The file holds the new text.
    Wrapped,
    /// The file holds the first read.
    Original,
    /// The read failed, or the file holds other bytes, which another program wrote.
    Unrecovered,
}

pub fn judge_readback(read: Option<&[u8]>, new_text: &[u8], first: &[u8]) -> Readback {
    match read {
        Some(bytes) if bytes == new_text => Readback::Wrapped,
        Some(bytes) if bytes == first => Readback::Original,
        _ => Readback::Unrecovered,
    }
}

/// The restart step of the `INSTALL.md` client reference after a wrap.
pub fn restart_step(id: &ServerId) -> String {
    let label = id.client.label();
    match (id.client, &id.project) {
        (ClientId::ClaudeCodeLocal, Some(project)) => {
            format!("Start a new {label} session in {project}.")
        }
        (ClientId::ClaudeCodeUser | ClientId::ClaudeCodeLocal | ClientId::Codex, _)
        | (ClientId::GeminiCli, _) => format!("Start a new {label} session."),
        _ => format!("Quit and reopen {label}."),
    }
}

#[cfg(test)]
mod tests;
