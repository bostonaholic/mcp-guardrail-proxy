use std::ffi::{OsStr, OsString};
use std::fs::{self, OpenOptions};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

use crate::clients::{Platform, client_files};

use super::{BACKUP_SUFFIX, EXECUTE_BITS, HostEnv, OWNER_ONLY, PROXY_NAME, WrapRefusal};

/// The binary and the audit log path that every row of a wrap writes.
pub(super) struct Ready {
    pub(super) bin: String,
    pub(super) audit_log: String,
}

/// The checks that turn Wrap off for every row. None of them creates a file or a folder, so
/// the scan runs them too.
pub(super) fn ready(env: &HostEnv, path: Option<&OsStr>) -> Result<Ready, WrapRefusal> {
    if env.platform == Platform::Other {
        return Err(WrapRefusal::Platform);
    }
    let bin = match find_binary(env, path) {
        None => {
            return Err(WrapRefusal::NoBinary {
                cargo: cargo_binary(env),
            });
        }
        Some(found) => found
            .into_os_string()
            .into_string()
            .map_err(|raw| WrapRefusal::BinaryNotUtf8 { path: raw.into() })?,
    };
    if let Some(refusal) = audit_log_refusal(env) {
        return Err(refusal);
    }
    let audit_log = env
        .audit_log_path
        .to_str()
        .ok_or_else(|| WrapRefusal::AuditNotUtf8 {
            path: env.audit_log_path.clone(),
        })?
        .to_string();
    Ok(Ready { bin, audit_log })
}

fn is_executable_file(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|metadata| {
        metadata.is_file() && metadata.permissions().mode() & EXECUTE_BITS != 0
    })
}

/// The first executable regular file `name` in the folders of `path`, as `command -v` finds it.
pub(super) fn find_on_path(name: &str, path: Option<&OsStr>) -> Option<PathBuf> {
    std::env::split_paths(path?)
        .filter(|folder| folder.is_absolute())
        .map(|folder| folder.join(name))
        .find(|candidate| is_executable_file(candidate))
}

fn non_empty(value: &Option<OsString>) -> Option<PathBuf> {
    value
        .as_ref()
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

/// `${CARGO_INSTALL_ROOT:-${CARGO_HOME:-$HOME/.cargo}}/bin/mcp-guardrail-proxy`, where install
/// step 2 puts the binary.
fn cargo_binary(env: &HostEnv) -> PathBuf {
    non_empty(&env.cargo_install_root)
        .or_else(|| non_empty(&env.cargo_home))
        .unwrap_or_else(|| env.home.join(".cargo"))
        .join("bin")
        .join(PROXY_NAME)
}

/// The binary that install step 3 finds: the first on `path`, else the cargo install folder.
pub fn find_binary(env: &HostEnv, path: Option<&OsStr>) -> Option<PathBuf> {
    find_on_path(PROXY_NAME, path).or_else(|| {
        let cargo = cargo_binary(env);
        is_executable_file(&cargo).then_some(cargo)
    })
}

/// The path as the OS resolves it, also when its end does not exist yet: the canonical form of
/// the nearest folder that exists, joined with the rest, where each `..` drops the part before
/// it, as `create_dir_all` and an open resolve it.
fn resolved(path: &Path) -> PathBuf {
    let parts: Vec<Component<'_>> = path.components().collect();
    for keep in (1..parts.len()).rev() {
        let base: PathBuf = parts[..keep].iter().collect();
        let Ok(mut resolved) = fs::canonicalize(&base) else {
            continue;
        };
        for part in &parts[keep..] {
            match part {
                Component::ParentDir => {
                    resolved.pop();
                }
                Component::CurDir => {}
                other => resolved.push(other.as_os_str()),
            }
        }
        return resolved;
    }
    path.to_path_buf()
}

/// A default macOS volume ignores case, so `~/.Cursor/MCP.json` is `~/.cursor/mcp.json`.
fn same_ignoring_ascii_case(left: &Path, right: &Path) -> bool {
    left.as_os_str()
        .as_bytes()
        .eq_ignore_ascii_case(right.as_os_str().as_bytes())
}

pub(super) fn same_file(left: &fs::Metadata, right: &fs::Metadata) -> bool {
    left.dev() == right.dev() && left.ino() == right.ino()
}

fn names_backup(name: &OsStr) -> bool {
    name.to_string_lossy().contains(BACKUP_SUFFIX)
}

/// A proxy appends audit lines to its log. So the log must not be a client file of the table,
/// whether that file exists or not, nor a backup or a kept copy, directly or through a link.
fn audit_log_refusal(env: &HostEnv) -> Option<WrapRefusal> {
    let path = &env.audit_log_path;
    let Some(text) = path.to_str() else {
        return Some(WrapRefusal::AuditNotUtf8 { path: path.clone() });
    };
    if text.is_empty() {
        return Some(WrapRefusal::AuditEmpty);
    }
    let shown = text.to_string();
    if !path.is_absolute() {
        return Some(WrapRefusal::AuditRelative { path: shown });
    }
    let Some(name) = path.file_name() else {
        return Some(WrapRefusal::AuditNoFileName { path: shown });
    };
    if names_backup(name) {
        return Some(WrapRefusal::AuditNamesBackup { path: shown });
    }
    let is_link = fs::symlink_metadata(path).is_ok_and(|metadata| metadata.is_symlink());
    let target = fs::metadata(path);
    if is_link
        && target
            .as_ref()
            .is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
    {
        return Some(WrapRefusal::AuditLinkToMissing);
    }
    let audit = resolved(path);
    let clients = client_files(env.platform, &env.home);
    let named = clients
        .iter()
        .find(|file| same_ignoring_ascii_case(&audit, &resolved(&file.path)));
    if let Some(file) = named {
        return Some(WrapRefusal::AuditNamesClient {
            path: shown,
            file: file.path.clone(),
        });
    }
    let Ok(target) = target else {
        return None;
    };
    let linked = clients
        .iter()
        .find(|file| fs::metadata(&file.path).is_ok_and(|client| same_file(&client, &target)));
    if let Some(file) = linked {
        return Some(WrapRefusal::AuditNamesClient {
            path: shown,
            file: file.path.clone(),
        });
    }
    let real_name = fs::canonicalize(path)
        .ok()
        .and_then(|real| real.file_name().map(OsStr::to_os_string));
    if real_name.is_some_and(|name| names_backup(&name)) {
        return Some(WrapRefusal::AuditNamesBackup { path: shown });
    }
    None
}

/// Makes sure a proxy can open the audit log, with the open of `JsonlAuditSink::create`
/// in the proxy's `telemetry.rs`. A missing log becomes an empty file, as the first proxy start
/// would make it. Metadata comes first, because an open of a named pipe blocks.
pub(super) fn prepare_audit_log(path: &Path) -> Result<(), WrapRefusal> {
    let shown = path.display().to_string();
    let cannot_open = |error: io::Error| WrapRefusal::AuditCannotOpen {
        path: shown.clone(),
        error,
    };
    match fs::metadata(path) {
        Ok(metadata) if metadata.is_dir() => {
            return Err(WrapRefusal::AuditIsFolder {
                path: shown.clone(),
            });
        }
        Ok(metadata) if !metadata.is_file() => {
            return Err(WrapRefusal::AuditNotAFile {
                path: shown.clone(),
            });
        }
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(cannot_open(error)),
    }
    if let Some(folder) = path.parent() {
        fs::create_dir_all(folder).map_err(cannot_open)?;
    }
    OpenOptions::new()
        .append(true)
        .create(true)
        .mode(OWNER_ONLY)
        .open(path)
        .map(drop)
        .map_err(cannot_open)
}
