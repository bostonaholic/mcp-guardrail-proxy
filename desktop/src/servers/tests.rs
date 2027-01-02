use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::process::Command;
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use super::*;
use crate::clients::{ClientId, FileState, Status};

const SECS: u64 = 1_794_355_200;
const OK_PROXY: &str = "#!/bin/sh\nif [ \"$1\" = check-policy ]; then\n  echo 'policy OK: policies/default-policy.toml: 12 rules, 3 taint sources'\n  exit 0\nfi\nexit 0\n";
const CURSOR: &str = ".cursor/mcp.json";
const CURSOR_TEXT: &str = r#"{"mcpServers": {"files": {"command": "npx", "args": ["-y", "@scope/files"], "env": {"TOKEN": "tok-12345678"}}}}"#;
const WINDSURF: &str = ".codeium/windsurf/mcp_config.json";
const WINDSURF_TEXT: &str = r#"{"mcpServers": {"notes": {"command": "npx"}}}"#;
const PLUGIN_NOTE: &str =
    "Claude Code plugin servers are not listed here. The install steps in INSTALL.md wrap them.";
const CHANGED: &str = "changed while the app wrapped it. Scan again.";
const STOPPED_FILE: &str = "Not wrapped: an earlier row could not confirm";
const STOPPED_FILE_END: &str = "Read the result of that row.";
const CAP_REASON: &str = "The entry is over 64 KiB, too long for the app to pass to claude.";
const SECRET: &str = "tok-12345678";

/// Puts something other than a readable file at a client path.
type Prepare = fn(&Path);
/// Links a client path to `~/.claude.json`.
type Link = fn(&Path, &Path);
/// Changes one field of a first read, or says that this machine cannot.
type Change = fn(&mut FileState) -> bool;

fn write_script(path: &Path, body: &[u8]) {
    fs::create_dir_all(path.parent().expect("a script folder")).expect("create the script folder");
    fs::write(path, body).expect("write the stub script");
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("make the stub executable");
}

fn set_mode(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("set the file mode");
}

fn mode_of(path: &Path) -> u32 {
    fs::metadata(path).map_or(0, |metadata| metadata.mode() & 0o7777)
}

fn gid_of(path: &Path) -> u32 {
    fs::metadata(path).map_or(u32::MAX, |metadata| metadata.gid())
}

fn mkfifo(path: &Path) {
    let status = Command::new("mkfifo")
        .arg(path)
        .status()
        .expect("run mkfifo");
    assert!(status.success(), "mkfifo makes {}", path.display());
}

fn runs_as_root() -> bool {
    rustix::process::geteuid().is_root()
}

fn groups_of_user() -> Vec<u32> {
    let mut groups: Vec<u32> = rustix::process::getgroups()
        .unwrap_or_default()
        .into_iter()
        .map(|group| group.as_raw())
        .collect();
    groups.push(rustix::process::getegid().as_raw());
    groups
}

fn other_group_of_user(not: u32) -> Option<u32> {
    groups_of_user().into_iter().find(|group| *group != not)
}

fn group_user_is_not_in() -> u32 {
    groups_of_user().into_iter().max().unwrap_or(0) + 1
}

/// The group that a new file in `folder` gets from the OS.
fn new_file_group(folder: &Path) -> u32 {
    let probe = folder.join("group-probe");
    fs::write(&probe, "").expect("write the group probe");
    let group = gid_of(&probe);
    fs::remove_file(&probe).expect("remove the group probe");
    group
}

fn file_state(path: &Path) -> FileState {
    let metadata = fs::metadata(path).expect("read the file metadata");
    FileState {
        bytes: fs::read(path).expect("read the file"),
        mode: metadata.mode() & 0o7777,
        uid: metadata.uid(),
        gid: metadata.gid(),
    }
}

fn names_in(folder: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(folder)
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names
}

fn no_temp_or_kept_copy(folder: &Path) -> bool {
    names_in(folder)
        .iter()
        .all(|name| !name.ends_with(".tmp") && !name.contains(".bak-guardrail-"))
}

/// Every path under `root` with its type, mode, and bytes. A link is listed, not followed.
fn tree(root: &Path) -> Vec<String> {
    let mut lines = Vec::new();
    walk(root, root, &mut lines);
    lines.sort();
    lines
}

fn walk(root: &Path, folder: &Path, lines: &mut Vec<String>) {
    let Ok(entries) = fs::read_dir(folder) else {
        return;
    };
    for entry in entries.filter_map(Result::ok) {
        let path = entry.path();
        let name = path
            .strip_prefix(root)
            .unwrap_or(path.as_path())
            .display()
            .to_string();
        let Ok(metadata) = fs::symlink_metadata(&path) else {
            continue;
        };
        if metadata.file_type().is_symlink() {
            let target = fs::read_link(&path).unwrap_or_default();
            lines.push(format!("{name} -> {}", target.display()));
        } else if metadata.is_dir() {
            lines.push(format!("{name}/"));
            walk(root, &path, lines);
        } else if metadata.is_file() {
            let bytes = fs::read(&path).unwrap_or_default();
            lines.push(format!(
                "{name} {:o} {}",
                metadata.mode() & 0o7777,
                String::from_utf8_lossy(&bytes)
            ));
        } else {
            lines.push(format!("{name} (special)"));
        }
    }
}

/// Runs `work` on its own thread, so a call that blocks fails the test instead of hanging it.
fn within<T: Send + 'static>(
    limit: Duration,
    work: impl FnOnce() -> T + Send + 'static,
) -> Option<T> {
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = sender.send(work());
    });
    receiver.recv_timeout(limit).ok()
}

fn wait_until(limit: Duration, mut condition: impl FnMut() -> bool) -> bool {
    let start = Instant::now();
    while start.elapsed() < limit {
        if condition() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    condition()
}

fn login_shell_script(login: &[u8]) -> Vec<u8> {
    let mut body =
        b"#!/bin/sh\nprintf 'startup line\\n'\nprintf '%s%s\\n' '__MCP_GUARDRAIL_PATH__=' '"
            .to_vec();
    body.extend_from_slice(login);
    body.extend_from_slice(b"'\n");
    body
}

/// A temp root with a home folder, a `bin` folder that holds a passing proxy stub and an
/// `npx` stub, and a login shell stub that prints `<bin>:/usr/bin:/bin` as the PATH.
struct Sandbox {
    _dir: tempfile::TempDir,
    root: PathBuf,
    home: PathBuf,
    bin: PathBuf,
    shell: PathBuf,
    login: OsString,
}

fn sandbox() -> Sandbox {
    let dir = tempfile::tempdir().expect("create a temp dir");
    let root = dir.path().to_path_buf();
    let home = root.join("home");
    fs::create_dir_all(&home).expect("create the sandbox home");
    let bin = root.join("bin");
    write_script(&bin.join("mcp-guardrail-proxy"), OK_PROXY.as_bytes());
    write_script(&bin.join("npx"), b"#!/bin/sh\nexit 0\n");
    let login = OsString::from(format!("{}:/usr/bin:/bin", bin.display()));
    let shell = root.join("login-shell");
    write_script(&shell, &login_shell_script(login.as_bytes()));
    Sandbox {
        _dir: dir,
        root,
        home,
        bin,
        shell,
        login,
    }
}

impl Sandbox {
    fn env(&self) -> HostEnv {
        HostEnv {
            home: self.home.clone(),
            platform: Platform::MacOs,
            path: Some(self.login.clone()),
            cargo_install_root: None,
            cargo_home: None,
            audit_log_path: self.home.join(".local/state/mcp-guardrail/audit.jsonl"),
            shell: Some(self.shell.clone().into_os_string()),
        }
    }

    fn with_login_path(mut self, login: OsString) -> Sandbox {
        write_script(&self.shell, &login_shell_script(login.as_bytes()));
        self.login = login;
        self
    }

    fn bin_text(&self) -> String {
        self.bin.join("mcp-guardrail-proxy").display().to_string()
    }

    fn npx_text(&self) -> String {
        self.bin.join("npx").display().to_string()
    }

    fn audit_text(&self) -> String {
        self.env().audit_log_path.display().to_string()
    }

    fn login_text(&self) -> String {
        self.login.to_string_lossy().into_owned()
    }

    fn put(&self, relative: &str, text: &str) -> PathBuf {
        let path = self.home.join(relative);
        fs::create_dir_all(path.parent().expect("a parent folder"))
            .expect("create the client folder");
        fs::write(&path, text).expect("write the client file");
        path
    }

    fn kept_copy(&self, relative: &str) -> PathBuf {
        self.home.join(format!("{relative}.bak-guardrail-{SECS}"))
    }
}

/// `CURSOR_TEXT` with the step 6 entry of `INSTALL.md:146-155`, spliced in place.
fn wrapped_cursor_text(sb: &Sandbox) -> String {
    format!(
        r#"{{"mcpServers": {{"files": {{"command": "{bin}", "args": ["proxy","--audit-log","{audit}","--","{npx}","-y","@scope/files"], "env": {{"TOKEN": "tok-12345678"}}}}}}}}"#,
        bin = sb.bin_text(),
        audit = sb.audit_text(),
        npx = sb.npx_text(),
    )
}

fn server(client: ClientId, name: &str) -> ServerId {
    ServerId {
        client,
        project: None,
        name: name.to_string(),
    }
}

fn outcomes(report: &Result<WrapReport, String>) -> Vec<Outcome> {
    report.as_ref().map_or_else(
        |_| Vec::new(),
        |report| report.results.iter().map(|result| result.outcome).collect(),
    )
}

/// Every result message, one per line, or the refusal text.
fn messages(report: &Result<WrapReport, String>) -> String {
    match report {
        Ok(report) => report
            .results
            .iter()
            .map(|result| result.message.clone())
            .collect::<Vec<_>>()
            .join("\n"),
        Err(error) => error.clone(),
    }
}

fn listed_rows(view: &ServersView) -> Vec<(String, String, String, String)> {
    let mut rows: Vec<(String, String, String, String)> = view
        .rows
        .iter()
        .map(|row| {
            (
                row.server.clone(),
                row.client.clone(),
                row.scope.clone(),
                row.file.clone(),
            )
        })
        .collect();
    rows.sort();
    rows
}

fn listed_ids(view: &ServersView) -> Vec<ServerId> {
    let mut ids: Vec<ServerId> = view.rows.iter().map(|row| row.id.clone()).collect();
    ids.sort_by(|left, right| left.name.cmp(&right.name));
    ids
}

fn statuses(view: &ServersView) -> Vec<(String, Status)> {
    let mut rows: Vec<(String, Status)> = view
        .rows
        .iter()
        .map(|row| (row.server.clone(), row.status))
        .collect();
    rows.sort_by(|left, right| left.0.cmp(&right.0));
    rows
}

fn selectable(view: &ServersView) -> Vec<(String, bool)> {
    let mut rows: Vec<(String, bool)> = view
        .rows
        .iter()
        .map(|row| (row.server.clone(), row.selectable))
        .collect();
    rows.sort();
    rows
}

struct RowSetup {
    env: HostEnv,
    id: ServerId,
    bin: String,
    audit: String,
    login: OsString,
}

impl RowSetup {
    fn new(sb: &Sandbox, id: ServerId) -> RowSetup {
        RowSetup {
            env: sb.env(),
            id,
            bin: sb.bin_text(),
            audit: sb.audit_text(),
            login: sb.login.clone(),
        }
    }

    fn inputs(&self) -> RowInputs<'_> {
        RowInputs {
            env: &self.env,
            id: &self.id,
            bin: &self.bin,
            audit_log: &self.audit,
            login_path: Some(&self.login),
            unix_secs: SECS,
        }
    }
}

mod child;
mod claude;
mod file_wrap;
mod file_wrap_errors;
mod preflight;
mod run_rows;
mod scan;
