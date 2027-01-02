use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;
use std::{fs, io};

use serde_json::Value;

use crate::clients::{
    ClientFile, ClientId, FileState, Found, ServerId, Status, claude_code_blocker, find_entry,
    hidden_forms, holds, restart_step, shown_line, wrapped_entry,
};

use super::child::exit_text;
use super::fs_ops::{create_kept_copy, write_backup, write_failure};
use super::preflight::find_on_path;
use super::wrap::{failed_before, no_longer_in, skipped, with_kept_copy_removed};
use super::{CHANGED, ChildOutput, ChildRun, Outcome, RowEnd, RowInputs, backup_path, run_child};

pub const CLAUDE_CALL_TIMEOUT: Duration = Duration::from_secs(60);
const RESTORE_HINT: &str = "See Restore a server in desktop/README.md.";

/// `claude` with an argument vector and no shell, so no shell parses a name or an entry. A
/// local-scope call runs in the project folder, with `PWD` set to the path as
/// `~/.claude.json` names it, because `claude` finds the project by that path.
fn claude_command(
    claude: &Path,
    args: &[&str],
    project: Option<&str>,
    path: Option<&OsStr>,
) -> Command {
    let mut command = Command::new(claude);
    command
        .args(args)
        .env("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "1");
    if let Some(path) = path {
        command.env("PATH", path);
    }
    if let Some(project) = project {
        command.current_dir(project).env("PWD", project);
    }
    command
}

/// What `~/.claude.json` holds for one server after a `claude` call.
enum Stored {
    Gone,
    Entry(Value),
    /// The file cannot be read or does not parse, so the app cannot tell what `claude` did.
    Unknown,
}

fn stored_entry(file: &ClientFile, id: &ServerId) -> Stored {
    let Ok(bytes) = fs::read(&file.path) else {
        return Stored::Unknown;
    };
    let Ok(text) = String::from_utf8(bytes) else {
        return Stored::Unknown;
    };
    match find_entry(file, &text, id, &|folder| folder.is_dir()) {
        Found::Entry { value, .. } => Stored::Entry(value),
        Found::Missing => Stored::Gone,
        Found::NotParsed(_) => Stored::Unknown,
    }
}

fn passed(run: &io::Result<ChildRun>) -> bool {
    matches!(run, Ok(ChildRun { exit: Some(status), .. }) if status.success())
}

/// How a `claude` call ended, with the last line of its output when the app can show it with
/// every hidden form hidden. The app shows no output of a call that it stopped at its timeout,
/// and none of an output over 64 KiB, because it never cuts an output inside a value.
fn call_text(call: &str, run: &io::Result<ChildRun>, forms: &[Vec<u8>]) -> String {
    let run = match run {
        Ok(run) => run,
        Err(error) => return format!("claude mcp {call} could not start: {error}"),
    };
    let how = format!(
        "claude mcp {call} {}",
        exit_text(run.exit, CLAUDE_CALL_TIMEOUT)
    );
    if run.exit.is_none() {
        return format!("{how}, so the app stopped it and shows none of its output");
    }
    let mut too_long = false;
    for stream in [&run.stderr, &run.stdout] {
        match stream {
            ChildOutput::Whole(output) => {
                if let Some(line) = shown_line(output, forms) {
                    return format!("{how}: {line}");
                }
            }
            ChildOutput::TooLong => too_long = true,
            ChildOutput::Dropped => {}
        }
    }
    if too_long {
        return format!("{how}. Its output was too long to show, over 64 KiB");
    }
    how
}

fn keys_text(keys: &[String]) -> String {
    match keys {
        [key] => format!("key {key} is missing or changed"),
        _ => format!("keys {} are missing or changed", keys.join(", ")),
    }
}

/// An end that no read confirmed. The kept copy stays, and the message names it.
fn unrecovered(message: String) -> RowEnd {
    RowEnd {
        outcome: Outcome::Failed,
        message,
        unrecovered: true,
    }
}

/// One Claude Code row through `claude mcp remove` and `claude mcp add-json`, the writer of
/// `INSTALL.md` step 6. The app never writes `~/.claude.json` itself. A call that the app killed
/// at its timeout can still have made its change, so a read of the file after each call, never
/// the exit status, decides what comes next.
pub(super) fn wrap_claude_row(
    inputs: &RowInputs<'_>,
    file: &ClientFile,
    first: FileState,
    kept_copy: &mut Option<PathBuf>,
) -> RowEnd {
    let id = inputs.id;
    let name = id.name.as_str();
    let listed = &file.path;
    let shown = listed.display();
    let lookup = |program: &str| find_on_path(program, inputs.login_path);
    let Ok(text) = std::str::from_utf8(&first.bytes) else {
        return failed_before(
            None,
            format!("{shown} is not UTF-8 text, so the app left it as it is."),
        );
    };
    let original = match find_entry(file, text, id, &|folder| folder.is_dir()) {
        Found::NotParsed(reason) => {
            return skipped(format!("Not wrapped: {shown} {reason}. Scan again."));
        }
        Found::Missing => return skipped(no_longer_in(name, listed)),
        Found::Entry { status, .. } if status != Status::Wrappable => {
            return skipped(format!("Not wrapped: the entry is {} now.", status.name()));
        }
        Found::Entry { value, .. } => value,
    };
    if let Some(blocker) =
        claude_code_blocker(name, &original, inputs.bin, inputs.audit_log, &lookup)
    {
        return skipped(format!("Not wrapped: {blocker}"));
    }
    let (Some(claude), Ok((wrapped, notes))) = (
        lookup("claude"),
        wrapped_entry(&original, inputs.bin, inputs.audit_log, &lookup),
    ) else {
        return failed_before(
            None,
            format!("The app could not build the new entry. It left {shown} as it was."),
        );
    };
    let (Ok(sent), Ok(original_text)) = (
        serde_json::to_string(&wrapped),
        serde_json::to_string(&original),
    ) else {
        return failed_before(
            None,
            format!("The app could not build the new entry. It left {shown} as it was."),
        );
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
    let saved = kept.display();
    let forms = hidden_forms(&original);
    // Equality, not `holds`: an entry with one more key, such as a new `env` key, holds the
    // first read, and the remove would then delete that key.
    if !matches!(stored_entry(file, id), Stored::Entry(now) if now == original) {
        return failed_before(Some(&kept), format!("{shown} {CHANGED}"));
    }
    let scope = match id.client {
        ClientId::ClaudeCodeLocal => "local",
        _ => "user",
    };
    let project = id.project.as_deref();
    let call = |args: &[&str]| {
        run_child(
            &mut claude_command(&claude, args, project, inputs.login_path),
            CLAUDE_CALL_TIMEOUT,
        )
    };
    let not_readable = |after: &str| {
        unrecovered(format!(
            "The app cannot read {shown} after claude mcp {after}, so it stopped. The original entry of {name} is in {saved}. {RESTORE_HINT}"
        ))
    };
    let other_form = |keys: &[String]| {
        unrecovered(format!(
            "Server {name} is not in the form the app wrote: {}. Its original entry is in {saved}. {RESTORE_HINT}",
            keys_text(keys)
        ))
    };
    // The add-back of the original after a call that removed the server and stored nothing.
    let add_back = |why: String| {
        let back = call(&["mcp", "add-json", name, &original_text, "--scope", scope]);
        match stored_entry(file, id) {
            Stored::Entry(stored) => match holds(&stored, &original) {
                Ok(()) => failed_before(
                    Some(&kept),
                    format!(
                        "{why}. The app added the original entry back, so {name} is as it was."
                    ),
                ),
                Err(keys) => other_form(&keys),
            },
            Stored::Gone => unrecovered(format!(
                "{why}. Server {name} is removed, and the app could not add it back. The add-back: {}. Its entry is in {saved}. {RESTORE_HINT}",
                call_text("add-json", &back, &forms)
            )),
            Stored::Unknown => not_readable("add-json"),
        }
    };
    let remove = call(&["mcp", "remove", name, "--scope", scope]);
    match stored_entry(file, id) {
        Stored::Unknown => return not_readable("remove"),
        Stored::Entry(stored) => {
            return match holds(&stored, &original) {
                Ok(()) => failed_before(
                    Some(&kept),
                    format!(
                        "{}, and {name} is still in {shown}. The app made no change.",
                        call_text("remove", &remove, &forms)
                    ),
                ),
                Err(keys) => other_form(&keys),
            };
        }
        Stored::Gone if !passed(&remove) => {
            return add_back(format!(
                "{}, and it removed {name}",
                call_text("remove", &remove, &forms)
            ));
        }
        Stored::Gone => {}
    }
    let add = call(&["mcp", "add-json", name, &sent, "--scope", scope]);
    match stored_entry(file, id) {
        Stored::Unknown => not_readable("add-json"),
        Stored::Gone => add_back(call_text("add-json", &add, &forms)),
        Stored::Entry(stored) => match holds(&stored, &wrapped) {
            Err(keys) => other_form(&keys),
            Ok(()) => {
                let mut message = with_kept_copy_removed(
                    &kept,
                    format!(
                        "Wrapped. Backup: {}. {}",
                        backup_path(listed).display(),
                        restart_step(id)
                    ),
                );
                if !notes.is_empty() {
                    message.push_str(&format!(" Notes: {}.", notes.join(", ")));
                }
                RowEnd {
                    outcome: Outcome::Wrapped,
                    message,
                    unrecovered: false,
                }
            }
        },
    }
}
