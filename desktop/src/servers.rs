//! Reads the MCP client config files under the home folder for the Servers tab, and wraps the
//! rows that the page selects.

mod child;
mod claude;
mod fs_ops;
mod preflight;
mod wrap;

use std::ffi::OsString;
use std::os::unix::fs::FileTypeExt;
use std::path::{Path, PathBuf};
use std::{fmt, fs, io};

use serde::Serialize;
use serde_json::Value;

use crate::clients::{
    ClientId, Layout, Platform, ServerId, ServerRow, Status, claude_code_blocker, client_files,
    file_row, scan_text_with,
};

use preflight::{find_on_path, ready};

pub use child::*;
pub use claude::*;
pub use fs_ops::*;
pub use preflight::*;
pub use wrap::*;

const PROXY_NAME: &str = "mcp-guardrail-proxy";
const BUSY: &str = "A wrap is already running.";
const CHANGED: &str = "changed while the app wrapped it. Scan again.";
const BACKUP_SUFFIX: &str = ".bak-guardrail";
const LOG_PREFIX: &str = "mcp-guardrail-desktop:";
/// The mode of every file the app creates before it gives the file its final mode.
const OWNER_ONLY: u32 = 0o600;
const PERMISSION_BITS: u32 = 0o7777;
const EXECUTE_BITS: u32 = 0o111;

/// What the scan and the wrap read from the app's environment, passed as values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostEnv {
    pub home: PathBuf,
    pub platform: Platform,
    pub path: Option<OsString>,
    pub cargo_install_root: Option<OsString>,
    pub cargo_home: Option<OsString>,
    pub audit_log_path: PathBuf,
    pub shell: Option<OsString>,
}

/// What the Servers tab shows.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ServersView {
    pub wrapped: usize,
    pub rows: Vec<ServerRow>,
    pub binary: Option<String>,
    pub audit_log_path: String,
    pub problem: Option<String>,
    pub notes: Vec<String>,
}

const PLUGIN_NOTE: &str =
    "Claude Code plugin servers are not listed here. The install steps in INSTALL.md wrap them.";
const SCAN_STOPPED: &str = "The scan stopped on an internal error.";

impl ServersView {
    /// A view with no rows that shows only `problem`.
    pub fn problem_only(problem: String) -> ServersView {
        ServersView {
            wrapped: 0,
            rows: Vec::new(),
            binary: None,
            audit_log_path: String::new(),
            problem: Some(problem),
            notes: Vec::new(),
        }
    }

    /// The view after a scan task panicked. It never holds the panic text, which can quote
    /// config text.
    pub fn stopped() -> ServersView {
        ServersView::problem_only(SCAN_STOPPED.to_string())
    }
}

/// One client file as the scan found it.
enum FileRead {
    Missing,
    Text(String),
    Unreadable(String),
}

/// Reads a client file whole, with no size cap, because `~/.claude.json` holds project history
/// and a cap would hide its servers. Metadata comes before the open, because an open of a named
/// pipe blocks until a writer appears. `fs::metadata` follows a symlink, so a dotfile link gives
/// its target.
fn read_client_file(path: &Path) -> FileRead {
    let metadata = match fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return FileRead::Missing,
        Err(error) => return FileRead::Unreadable(format!("cannot be read: {error}")),
    };
    let kind = metadata.file_type();
    if kind.is_dir() {
        return FileRead::Unreadable("is a folder, not a file".to_string());
    }
    if kind.is_fifo() {
        return FileRead::Unreadable("is a named pipe, not a file".to_string());
    }
    if !kind.is_file() {
        return FileRead::Unreadable("is not a regular file".to_string());
    }
    match fs::read(path) {
        Err(error) => FileRead::Unreadable(format!("cannot be read: {error}")),
        Ok(bytes) => match String::from_utf8(bytes) {
            Ok(text) => FileRead::Text(text),
            Err(_) => FileRead::Unreadable("is not UTF-8 text".to_string()),
        },
    }
}

/// Lists every entry of the client files under `env.home` that is not wrapped.
pub fn scan(env: &HostEnv) -> ServersView {
    let login = login_path(env);
    let path = login.path.as_deref();
    let ready = ready(env, path);
    let mut view = ServersView {
        wrapped: 0,
        rows: Vec::new(),
        binary: find_binary(env, path).and_then(|bin| bin.to_str().map(str::to_string)),
        audit_log_path: env.audit_log_path.display().to_string(),
        problem: ready.as_ref().err().map(WrapRefusal::to_string),
        notes: login.note.into_iter().collect(),
    };
    let lookup = |name: &str| find_on_path(name, path);
    let blocker = |id: &ServerId, entry: &Value| match (id.client, &ready) {
        (ClientId::ClaudeCodeUser | ClientId::ClaudeCodeLocal, Ok(ready)) => {
            claude_code_blocker(&id.name, entry, &ready.bin, &ready.audit_log, &lookup)
        }
        _ => None,
    };
    for file in client_files(env.platform, &env.home) {
        let read = read_client_file(&file.path);
        if file.layout == Layout::ClaudeJson && !matches!(read, FileRead::Missing) {
            view.notes.push(PLUGIN_NOTE.to_string());
        }
        match read {
            FileRead::Missing => {}
            FileRead::Unreadable(cause) => {
                view.rows.push(file_row(&file, Status::Unreadable, cause));
            }
            FileRead::Text(text) => {
                let found = scan_text_with(&file, &text, &|folder| folder.is_dir(), &blocker);
                view.wrapped += found.wrapped;
                view.rows.extend(found.rows);
            }
        }
    }
    for row in &mut view.rows {
        row.selectable &= ready.is_ok();
    }
    view
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Outcome {
    Wrapped,
    Skipped,
    Failed,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct WrapResult {
    pub id: ServerId,
    pub client: String,
    pub server: String,
    pub outcome: Outcome,
    pub message: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct WrapReport {
    pub results: Vec<WrapResult>,
}

/// Why Wrap is off for every row. `Display` is the window text.
#[derive(Debug)]
enum WrapRefusal {
    Platform,
    NoBinary {
        cargo: PathBuf,
    },
    BinaryNotUtf8 {
        path: PathBuf,
    },
    AuditNotUtf8 {
        path: PathBuf,
    },
    AuditEmpty,
    AuditRelative {
        path: String,
    },
    AuditNoFileName {
        path: String,
    },
    AuditNamesBackup {
        path: String,
    },
    AuditLinkToMissing,
    AuditNamesClient {
        path: String,
        file: PathBuf,
    },
    AuditIsFolder {
        path: String,
    },
    AuditNotAFile {
        path: String,
    },
    AuditCannotOpen {
        path: String,
        error: io::Error,
    },
    CheckPolicy {
        bin: String,
        how: String,
        line: Option<String>,
    },
}

impl fmt::Display for WrapRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const CHOOSE: &str = "Choose another audit log path.";
        match self {
            Self::Platform => f.write_str("The app wraps servers on macOS and Linux only."),
            Self::NoBinary { cargo } => write!(
                f,
                "Cannot find {PROXY_NAME} on your PATH or at {}. Install it with steps 2 and 3 of INSTALL.md.",
                cargo.display()
            ),
            Self::BinaryNotUtf8 { path } => write!(
                f,
                "The path of {PROXY_NAME}, {}, is not UTF-8, so the app cannot write it into a config file. Install the binary in a folder whose path is UTF-8.",
                path.display()
            ),
            Self::AuditNotUtf8 { path } => write!(
                f,
                "The audit log path {} is not UTF-8, so the app cannot write it into a config file. {CHOOSE}",
                path.display()
            ),
            Self::AuditEmpty => write!(f, "The audit log path is empty. {CHOOSE}"),
            Self::AuditRelative { path } => write!(
                f,
                "The audit log path {path} is not a full path that starts with /. {CHOOSE}"
            ),
            Self::AuditNoFileName { path } => {
                write!(f, "The audit log path {path} names no file. {CHOOSE}")
            }
            Self::AuditNamesBackup { path } => write!(
                f,
                "The audit log path {path} names a backup or a kept copy of a client config, and a wrapped server would write audit lines into it. {CHOOSE}"
            ),
            Self::AuditLinkToMissing => write!(
                f,
                "The audit log path is a link to a file that does not exist. Create that file, or choose another audit log path."
            ),
            Self::AuditNamesClient { path, file } => write!(
                f,
                "The audit log path {path} is the client config {}, and a wrapped server would write audit lines into it. {CHOOSE}",
                file.display()
            ),
            Self::AuditIsFolder { path } => write!(
                f,
                "The audit log {path} is a folder. A wrapped server could not open it, so the app wrapped nothing. Set a log file path in the General tab."
            ),
            Self::AuditNotAFile { path } => write!(
                f,
                "The audit log {path} is not a regular file. A wrapped server could not open it, so the app wrapped nothing. Set a log file path in the General tab."
            ),
            Self::AuditCannotOpen { path, error } => write!(
                f,
                "A wrapped server could not open the audit log {path}: {error}. The app wrapped nothing."
            ),
            Self::CheckPolicy { bin, how, line } => {
                write!(f, "{bin} check-policy {how}, so the app wrapped nothing.")?;
                match line {
                    Some(line) => write!(f, " Its last line: {line}"),
                    None => Ok(()),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
