use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use crate::clients::{ClientId, FileState, client_file};

use super::preflight::same_file;
use super::{BACKUP_SUFFIX, HostEnv, OWNER_ONLY, PERMISSION_BITS};

pub(super) fn real_path(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

pub(super) fn suffixed(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

pub(super) fn backup_path(listed: &Path) -> PathBuf {
    suffixed(listed, BACKUP_SUFFIX)
}

/// The bytes, mode, owner, and group of a file, all from one open.
pub(super) fn read_state(path: &Path) -> io::Result<FileState> {
    if !fs::metadata(path)?.is_file() {
        return Err(io::Error::other("it is not a regular file"));
    }
    let mut file = File::open(path)?;
    let metadata = file.metadata()?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    Ok(FileState {
        bytes,
        mode: metadata.mode() & PERMISSION_BITS,
        uid: metadata.uid(),
        gid: metadata.gid(),
    })
}

/// Claude Code rewrites `~/.claude.json` while it runs, so only `claude` may change it
/// (`INSTALL.md` step 6), also through a link from another client path.
pub(super) fn is_claude_json(env: &HostEnv, real: &Path) -> bool {
    let Some(claude) = client_file(env.platform, &env.home, ClientId::ClaudeCodeUser) else {
        return false;
    };
    if fs::canonicalize(&claude.path).is_ok_and(|path| path == real) {
        return true;
    }
    match (fs::metadata(&claude.path), fs::metadata(real)) {
        (Ok(claude), Ok(other)) => same_file(&claude, &other),
        _ => false,
    }
}

/// A temp file that could not take the group of the file it replaces.
#[derive(Debug)]
struct GroupRefused(io::Error);

impl fmt::Display for GroupRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "cannot set the group: {}", self.0)
    }
}

impl std::error::Error for GroupRefused {}

fn is_group_refusal(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|inner| inner.is::<GroupRefused>())
}

pub(super) fn write_failure(error: &io::Error, listed: &Path, target: &Path) -> String {
    if is_group_refusal(error) {
        format!(
            "The app cannot give the new file the group of {}, so it left the file as it was.",
            listed.display()
        )
    } else {
        format!(
            "Cannot write {}: {error}. The app left {} as it was.",
            target.display(),
            listed.display()
        )
    }
}

/// Opens a new temp file with mode 0600 before its first byte, so no other user can read a copy
/// of a `0600` file. `create_new` refuses a name that exists, which also stops a write through a
/// link. The group of the file it replaces comes right after the open, because a new file takes
/// the folder's or the process's group, and members of that group could read a `0640` file.
pub fn open_temp(path: &Path, gid: u32) -> io::Result<File> {
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(OWNER_ONLY)
        .open(path)?;
    if let Err(error) = std::os::unix::fs::fchown(&file, None, Some(gid)) {
        let _ = fs::remove_file(path);
        return Err(io::Error::new(error.kind(), GroupRefused(error)));
    }
    Ok(file)
}

/// Writes and syncs a temp file, then gives it the mode of the file it replaces. On any error
/// the temp file goes.
pub(super) fn write_temp(path: &Path, bytes: &[u8], gid: u32, mode: u32) -> io::Result<()> {
    let mut file = open_temp(path, gid)?;
    let written = file
        .write_all(bytes)
        .and_then(|()| file.sync_all())
        .and_then(|()| file.set_permissions(fs::Permissions::from_mode(mode)));
    if written.is_err() {
        let _ = fs::remove_file(path);
    }
    written
}

/// `<file>.bak-guardrail` beside the listed path, as step 6.1 names it. The rename replaces a
/// link at that name and never writes through it.
pub(super) fn write_backup(listed: &Path, first: &FileState) -> io::Result<()> {
    let backup = backup_path(listed);
    let temp = suffixed(&backup, &format!(".{}.tmp", std::process::id()));
    write_temp(&temp, &first.bytes, first.gid, first.mode)?;
    fs::rename(&temp, &backup).inspect_err(|_| {
        let _ = fs::remove_file(&temp);
    })
}

/// The original under a name that no later backup write reaches, kept until a read confirms
/// the row's end. `create_new` fails when any file or link has the name.
pub(super) fn create_kept_copy(
    listed: &Path,
    bytes: &[u8],
    unix_secs: u64,
) -> Result<PathBuf, (PathBuf, io::Error)> {
    let kept = suffixed(listed, &format!("{BACKUP_SUFFIX}-{unix_secs}"));
    let mut file = match OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(OWNER_ONLY)
        .open(&kept)
    {
        Ok(file) => file,
        Err(error) => return Err((kept, error)),
    };
    if let Err(error) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        let _ = fs::remove_file(&kept);
        return Err((kept, error));
    }
    Ok(kept)
}
