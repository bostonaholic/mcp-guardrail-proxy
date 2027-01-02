use std::collections::HashSet;
use std::ffi::OsStr;
use std::panic::{self, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, TryLockError};
use std::time::{Duration, Instant};
use std::{fs, io};

use crate::clients::{
    ClientFile, FileState, Found, Layout, Readback, ServerId, Status, checked_new_text,
    client_file, find_entry, judge_readback, restart_step,
};

use super::child::check_policy;
use super::fs_ops::{
    create_kept_copy, is_claude_json, read_state, real_path, suffixed, write_backup, write_failure,
    write_temp,
};
use super::preflight::{find_on_path, prepare_audit_log, ready};
use super::{
    BUSY, CHANGED, HostEnv, LOG_PREFIX, Outcome, WrapReport, WrapResult, backup_path, login_path,
    wrap_claude_row,
};

/// Wraps the requested rows, one at a time in request order. A problem with one row is a row
/// result. The `Err` text refuses the whole request before any write.
pub fn wrap_request(
    lock: &Mutex<()>,
    env: &HostEnv,
    rows: &[ServerId],
    unix_secs: u64,
) -> Result<WrapReport, String> {
    // The lock guards no data, and each row keeps its original before its change, so a lock
    // that a panic poisoned is free.
    let _running = match lock.try_lock() {
        Ok(guard) => guard,
        Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
        Err(TryLockError::WouldBlock) => return Err(BUSY.to_string()),
    };
    if rows.is_empty() {
        return Ok(WrapReport {
            results: Vec::new(),
        });
    }
    let started = Instant::now();
    let login = login_path(env);
    let login = login.path.as_deref();
    let ready = ready(env, login).map_err(|refusal| refusal.to_string())?;
    check_policy(&ready.bin, login).map_err(|refusal| refusal.to_string())?;
    prepare_audit_log(&env.audit_log_path).map_err(|refusal| refusal.to_string())?;
    let results = run_rows(env, rows, &mut |id, kept_copy| {
        let inputs = RowInputs {
            env,
            id,
            bin: &ready.bin,
            audit_log: &ready.audit_log,
            login_path: login,
            unix_secs,
        };
        wrap_row(&inputs, kept_copy)
    });
    log_summary(&results, started.elapsed());
    Ok(WrapReport { results })
}

fn row_result(id: &ServerId, end: RowEnd) -> WrapResult {
    WrapResult {
        id: id.clone(),
        client: id.client.label().to_string(),
        server: id.name.clone(),
        outcome: end.outcome,
        message: end.message,
    }
}

fn log_summary(results: &[WrapResult], elapsed: Duration) {
    let count = |outcome: Outcome| {
        results
            .iter()
            .filter(|result| result.outcome == outcome)
            .count()
    };
    eprintln!(
        "{LOG_PREFIX} wrap: {} wrapped, {} skipped, {} failed in {} ms",
        count(Outcome::Wrapped),
        count(Outcome::Skipped),
        count(Outcome::Failed),
        elapsed.as_millis()
    );
}

/// How one row ended. `unrecovered` is an end that no read confirmed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RowEnd {
    pub outcome: Outcome,
    pub message: String,
    pub unrecovered: bool,
}

pub(super) fn skipped(message: String) -> RowEnd {
    RowEnd {
        outcome: Outcome::Skipped,
        message,
        unrecovered: false,
    }
}

/// A row that failed before its change. A kept copy is no longer needed, so it goes.
pub(super) fn failed_before(kept_copy: Option<&Path>, message: String) -> RowEnd {
    RowEnd {
        outcome: Outcome::Failed,
        message: match kept_copy {
            Some(kept) => with_kept_copy_removed(kept, message),
            None => message,
        },
        unrecovered: false,
    }
}

/// An end that a read confirmed removes the kept copy. A failed remove keeps the outcome and
/// names the copy, which holds the `env` values.
pub(super) fn with_kept_copy_removed(kept_copy: &Path, message: String) -> String {
    match fs::remove_file(kept_copy) {
        Ok(()) => message,
        Err(error) => format!(
            "{message} The app could not remove {}, which holds your env values: {error}. Remove it.",
            kept_copy.display()
        ),
    }
}

pub(super) fn no_longer_in(name: &str, file: &Path) -> String {
    format!("Not wrapped: {name} is no longer in {}.", file.display())
}

/// What one row of a wrap needs besides its first read.
pub struct RowInputs<'a> {
    pub env: &'a HostEnv,
    pub id: &'a ServerId,
    pub bin: &'a str,
    pub audit_log: &'a str,
    pub login_path: Option<&'a OsStr>,
    pub unix_secs: u64,
}

impl RowInputs<'_> {
    fn file(&self) -> Option<ClientFile> {
        client_file(self.env.platform, &self.env.home, self.id.client)
    }
}

fn wrap_row(inputs: &RowInputs<'_>, kept_copy: &mut Option<PathBuf>) -> RowEnd {
    let id = inputs.id;
    let Some(file) = inputs.file() else {
        return skipped(format!(
            "Not wrapped: the app reads no {} config on this platform.",
            id.client.label()
        ));
    };
    let real = real_path(&file.path);
    if file.layout != Layout::ClaudeJson && is_claude_json(inputs.env, &real) {
        return failed_before(
            None,
            format!(
                "{} is ~/.claude.json, which changes only through the claude command, so the app left it as it is.",
                file.path.display()
            ),
        );
    }
    match read_state(&real) {
        Ok(first) => wrap_row_from(inputs, first, kept_copy),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            skipped(no_longer_in(&id.name, &file.path))
        }
        Err(error) => failed_before(
            None,
            format!(
                "Cannot read {}: {error}. The app left it as it is.",
                file.path.display()
            ),
        ),
    }
}

/// The row after its first read. Before the rename, a failure leaves the file as the first read
/// found it. The rename is the only write to the file in a row.
pub fn wrap_row_from(
    inputs: &RowInputs<'_>,
    first: FileState,
    kept_copy: &mut Option<PathBuf>,
) -> RowEnd {
    let id = inputs.id;
    let Some(file) = inputs.file() else {
        return skipped(format!(
            "Not wrapped: the app reads no {} config on this platform.",
            id.client.label()
        ));
    };
    match file.layout {
        Layout::ClaudeJson => wrap_claude_row(inputs, &file, first, kept_copy),
        Layout::CodexToml | Layout::Json { .. } => wrap_file_row(inputs, &file, first, kept_copy),
    }
}

/// A JSON or TOML row. The rename is its only write to the file.
fn wrap_file_row(
    inputs: &RowInputs<'_>,
    file: &ClientFile,
    first: FileState,
    kept_copy: &mut Option<PathBuf>,
) -> RowEnd {
    let id = inputs.id;
    let listed = &file.path;
    let shown = listed.display();
    let real = real_path(listed);
    let Ok(text) = std::str::from_utf8(&first.bytes) else {
        return failed_before(
            None,
            format!("{shown} is not UTF-8 text, so the app left it as it is."),
        );
    };
    match find_entry(file, text, id, &|folder| folder.is_dir()) {
        Found::NotParsed(reason) => {
            return skipped(format!("Not wrapped: {shown} {reason}. Scan again."));
        }
        Found::Missing => return skipped(no_longer_in(&id.name, listed)),
        Found::Entry { status, .. } if status != Status::Wrappable => {
            return skipped(format!("Not wrapped: the entry is {} now.", status.name()));
        }
        Found::Entry { .. } => {}
    }
    let lookup = |name: &str| find_on_path(name, inputs.login_path);
    let new = match checked_new_text(file, text, &id.name, inputs.bin, inputs.audit_log, &lookup) {
        Ok(new) => new,
        Err(error) => {
            return failed_before(
                None,
                format!(
                    "The app could not build the new entry: {}. It left {shown} as it was.",
                    error.reason
                ),
            );
        }
    };
    if let Err(error) = write_backup(listed, &first) {
        return failed_before(None, write_failure(&error, listed, &backup_path(listed)));
    }
    let kept = match create_kept_copy(listed, &first.bytes, inputs.unix_secs) {
        Ok(kept) => kept,
        Err((kept, error)) => {
            return failed_before(
                None,
                format!(
                    "Cannot create the kept copy {}: {error}. The app left {shown} as it was.",
                    kept.display()
                ),
            );
        }
    };
    *kept_copy = Some(kept.clone());
    let temp = suffixed(&real, &format!(".{}.tmp", std::process::id()));
    if let Err(error) = write_temp(&temp, new.text.as_bytes(), first.gid, first.mode) {
        return failed_before(Some(&kept), write_failure(&error, listed, &temp));
    }
    if !read_state(&real).is_ok_and(|now| now == first) {
        let _ = fs::remove_file(&temp);
        return failed_before(Some(&kept), format!("{shown} {CHANGED}"));
    }
    if fs::rename(&temp, &real).is_err() {
        let _ = fs::remove_file(&temp);
    }
    let readback = fs::read(&real).ok();
    let mut end = end_file_row(
        inputs,
        new.text.as_bytes(),
        &first,
        readback.as_deref(),
        &kept,
    );
    if end.outcome == Outcome::Wrapped && !new.notes.is_empty() {
        end.message
            .push_str(&format!(" Notes: {}.", new.notes.join(", ")));
    }
    end
}

/// Judges a file row by what the read after the rename holds, never by the rename's result.
pub fn end_file_row(
    inputs: &RowInputs<'_>,
    new_text: &[u8],
    first: &FileState,
    readback: Option<&[u8]>,
    kept_copy: &Path,
) -> RowEnd {
    let listed = inputs.file().map(|file| file.path).unwrap_or_default();
    let shown = listed.display();
    let kept = kept_copy.display();
    match judge_readback(readback, new_text, &first.bytes) {
        Readback::Wrapped => RowEnd {
            outcome: Outcome::Wrapped,
            message: with_kept_copy_removed(
                kept_copy,
                format!(
                    "Wrapped. Backup: {}. {}",
                    backup_path(&listed).display(),
                    restart_step(inputs.id)
                ),
            ),
            unrecovered: false,
        },
        Readback::Original => RowEnd {
            outcome: Outcome::Failed,
            message: with_kept_copy_removed(
                kept_copy,
                format!("The app could not replace {shown}, so the file is as it was."),
            ),
            unrecovered: false,
        },
        Readback::Unrecovered => RowEnd {
            outcome: Outcome::Failed,
            message: match readback {
                None => format!(
                    "The app cannot read {shown} after its write. Its original is in {kept}. Scan again."
                ),
                Some(_) => format!(
                    "{shown} changed after the app wrote it, so the app left it as it is. Its original is in {kept}. Scan again."
                ),
            },
            unrecovered: true,
        },
    }
}

/// Runs each row in request order. An end that no read confirmed, a panic included, stops the
/// later rows of that real file for this call, so no later row writes over an original that
/// only the kept copy holds. Rows of other files still run.
pub fn run_rows(
    env: &HostEnv,
    rows: &[ServerId],
    row: &mut dyn FnMut(&ServerId, &mut Option<PathBuf>) -> RowEnd,
) -> Vec<WrapResult> {
    let mut stopped: HashSet<PathBuf> = HashSet::new();
    let mut results = Vec::with_capacity(rows.len());
    for id in rows {
        let listed = client_file(env.platform, &env.home, id.client).map(|file| file.path);
        let real = listed.as_deref().map(real_path);
        let end = match &real {
            Some(real) if stopped.contains(real) => skipped(format!(
                "Not wrapped: an earlier row could not confirm {}. Read the result of that row.",
                real.display()
            )),
            _ => {
                let mut kept_copy = None;
                // The closure borrows only the row function and the kept copy slot, and the
                // slot is read only to name the copy, so a half-done row cannot be observed.
                let ran = panic::catch_unwind(AssertUnwindSafe(|| row(id, &mut kept_copy)));
                let end = ran
                    .unwrap_or_else(|_| panicked_end(id, listed.as_deref(), kept_copy.as_deref()));
                if end.unrecovered
                    && let Some(real) = &real
                {
                    stopped.insert(real.clone());
                }
                end
            }
        };
        let result = row_result(id, end);
        if result.outcome == Outcome::Failed {
            eprintln!(
                "{LOG_PREFIX} wrap failed: {} {}: {}",
                result.client, result.server, result.message
            );
        }
        results.push(result);
    }
    results
}

/// A row that panicked. The message never holds the panic text, which can quote config text.
fn panicked_end(id: &ServerId, listed: Option<&Path>, kept_copy: Option<&Path>) -> RowEnd {
    let file = listed.map_or_else(
        || format!("the {} config", id.client.label()),
        |listed| listed.display().to_string(),
    );
    let message = match kept_copy {
        Some(kept) => format!(
            "The app stopped this row on an internal error. {file} may have changed. Its original is in {}. See Restore a server in desktop/README.md.",
            kept.display()
        ),
        None => {
            format!("The app stopped this row on an internal error and made no change to {file}.")
        }
    };
    RowEnd {
        outcome: Outcome::Failed,
        message,
        unrecovered: true,
    }
}
