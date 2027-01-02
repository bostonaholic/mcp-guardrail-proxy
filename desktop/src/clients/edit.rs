use std::collections::BTreeMap;
use std::fmt;
use std::ops::Range;
use std::path::PathBuf;

use serde_json::Value;
use serde_json::value::RawValue;

use super::scan::{is_proxy_command, parse_toml, string_list};
use super::{CODEX_KEY, ClientFile, Found, Layout, ServerId, Status, find_entry};

/// The file text with one entry wrapped, and the step 5.3 notes that the wrap gave the row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewText {
    pub text: String,
    pub notes: Vec<String>,
}

/// Why the app cannot build the new text. The reason names keys, never values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EditError {
    pub reason: String,
}

fn edit_error(reason: &str) -> EditError {
    EditError {
        reason: reason.to_string(),
    }
}

/// The upstream command and the notes of `INSTALL.md` steps 5.3 and 5.4.
fn upstream_command(
    entry: &Value,
    command: &str,
    lookup: &dyn Fn(&str) -> Option<PathBuf>,
) -> (String, Vec<String>) {
    let mut notes = Vec::new();
    let upstream = if !command.contains('/') {
        let entry_sets_path = entry
            .get("env")
            .and_then(Value::as_object)
            .is_some_and(|env| env.contains_key("PATH"));
        let found = lookup(command)
            .and_then(|path| path.to_str().map(str::to_string))
            .filter(|path| path.starts_with('/'));
        match found {
            _ if entry_sets_path => {
                notes.push("uses the entry's PATH".to_string());
                command.to_string()
            }
            Some(path) => path,
            None => {
                notes.push("not found on PATH".to_string());
                command.to_string()
            }
        }
    } else if !command.starts_with('/') {
        match entry.get("cwd").and_then(Value::as_str) {
            Some(cwd) if cwd.starts_with('/') => {
                format!("{}/{command}", cwd.trim_end_matches('/'))
            }
            _ => {
                notes.push("relative command".to_string());
                command.to_string()
            }
        }
    } else {
        command.to_string()
    };
    let names_proxy = string_list(entry.get("args"))
        .is_some_and(|args| args.iter().any(|arg| is_proxy_command(arg)));
    if names_proxy {
        notes.push("an arg names mcp-guardrail-proxy".to_string());
    }
    (upstream, notes)
}

/// The `args` of the `INSTALL.md` step 6 entry.
fn wrapped_args(audit_log: &str, upstream: String, old_args: &[&str]) -> Vec<String> {
    let mut args = vec![
        "proxy".to_string(),
        "--audit-log".to_string(),
        audit_log.to_string(),
        "--".to_string(),
        upstream,
    ];
    args.extend(old_args.iter().map(|arg| arg.to_string()));
    args
}

/// The step 6 `command` and `args` of an entry, and the notes they gave.
struct Wrap {
    args: Vec<String>,
    notes: Vec<String>,
}

fn wrap_of(
    entry: &Value,
    audit_log: &str,
    lookup: &dyn Fn(&str) -> Option<PathBuf>,
) -> Result<Wrap, EditError> {
    let command = entry
        .get("command")
        .and_then(Value::as_str)
        .ok_or_else(|| edit_error("the entry has no command string"))?;
    let old_args = match entry.get("args") {
        None => Vec::new(),
        Some(_) => string_list(entry.get("args"))
            .ok_or_else(|| edit_error("the entry's args is not a list of strings"))?,
    };
    let (upstream, notes) = upstream_command(entry, command, lookup);
    Ok(Wrap {
        args: wrapped_args(audit_log, upstream, &old_args),
        notes,
    })
}

/// The new text of `file` with the entry `name` wrapped, parsed and classified in memory. A
/// failure here comes before any write.
pub fn checked_new_text(
    file: &ClientFile,
    text: &str,
    name: &str,
    bin: &str,
    audit_log: &str,
    lookup: &dyn Fn(&str) -> Option<PathBuf>,
) -> Result<NewText, EditError> {
    let id = ServerId {
        client: file.file_client(),
        project: None,
        name: name.to_string(),
    };
    let entry = match find_entry(file, text, &id, &|_| true) {
        Found::Entry { value, .. } => value,
        Found::Missing => return Err(edit_error("the entry is not in the file")),
        Found::NotParsed(reason) => return Err(EditError { reason }),
    };
    let wrap = wrap_of(&entry, audit_log, lookup)?;
    let new_text = match file.layout {
        Layout::Json { key, .. } => splice_json(text, key, name, bin, &wrap.args)?,
        Layout::CodexToml => edit_toml(text, name, bin, &wrap.args)?,
        Layout::ClaudeJson => {
            return Err(edit_error(
                "~/.claude.json changes only through the claude command",
            ));
        }
    };
    match find_entry(file, &new_text, &id, &|_| true) {
        Found::Entry {
            status: Status::AlreadyWrapped,
            ..
        } => Ok(NewText {
            text: new_text,
            notes: wrap.notes,
        }),
        _ => Err(edit_error(
            "the new text does not hold the entry in its wrapped form",
        )),
    }
}

/// Values by key, each a slice of the text that was parsed.
type RawMap<'a> = BTreeMap<String, &'a RawValue>;

fn raw_map<'a>(json: &'a str, what: &str) -> Result<RawMap<'a>, EditError> {
    serde_json::from_str(json).map_err(|_| edit_error(&format!("{what} is not a JSON object")))
}

/// The byte range of `raw` in `text`. `raw` borrows from `text`, so its offset is the distance
/// between the two pointers. A range outside `text` is an error, never a panic.
fn span_in(text: &str, raw: &RawValue) -> Result<Range<usize>, EditError> {
    let value = raw.get();
    let start = (value.as_ptr() as usize)
        .checked_sub(text.as_ptr() as usize)
        .ok_or_else(|| edit_error("a value lies outside the file text"))?;
    let range = start..start + value.len();
    match text.get(range.clone()) {
        Some(found) if found == value => Ok(range),
        _ => Err(edit_error("a value lies outside the file text")),
    }
}

/// Replaces the `command` and `args` values of one entry and keeps every other byte. With no
/// `args`, one `args` member goes right after the `command` value.
fn splice_json(
    text: &str,
    key: &str,
    name: &str,
    bin: &str,
    args: &[String],
) -> Result<String, EditError> {
    let top = raw_map(text, "the file")?;
    let servers = top
        .get(key)
        .ok_or_else(|| edit_error(&format!("the file has no {key} key")))?;
    let servers = raw_map(servers.get(), &format!("the {key} key"))?;
    let entry = servers
        .get(name)
        .ok_or_else(|| edit_error("the entry is not in the file"))?;
    let entry = raw_map(entry.get(), "the entry")?;
    let command = entry
        .get("command")
        .ok_or_else(|| edit_error("the entry has no command"))?;
    let command = span_in(text, command)?;
    let bin = serde_json::to_string(bin).map_err(|_| edit_error("the binary path"))?;
    let args_json = serde_json::to_string(args).map_err(|_| edit_error("the new args"))?;
    let mut edits = vec![(command.clone(), bin)];
    match entry.get("args") {
        Some(old_args) => edits.push((span_in(text, old_args)?, args_json)),
        None => edits.push((command.end..command.end, format!(",\"args\":{args_json}"))),
    }
    edits.sort_by_key(|(range, _)| range.start);
    let mut spliced = String::with_capacity(text.len() + 256);
    let mut copied = 0;
    for (range, replacement) in edits {
        spliced.push_str(
            text.get(copied..range.start)
                .ok_or_else(|| edit_error("the command and args values overlap"))?,
        );
        spliced.push_str(&replacement);
        copied = range.end;
    }
    spliced.push_str(
        text.get(copied..)
            .ok_or_else(|| edit_error("a value lies outside the file text"))?,
    );
    Ok(spliced)
}

/// A TOML basic string. The default form of `toml_edit` can pick a literal string for a value
/// that holds a backslash, and `INSTALL.md` step 6 asks for basic strings with `"` and `\` escaped.
fn basic_string(value: &str) -> Result<toml_edit::Value, EditError> {
    let mut quoted = String::with_capacity(value.len() + 2);
    quoted.push('"');
    for character in value.chars() {
        match character {
            '"' => quoted.push_str("\\\""),
            '\\' => quoted.push_str("\\\\"),
            '\n' => quoted.push_str("\\n"),
            '\t' => quoted.push_str("\\t"),
            '\r' => quoted.push_str("\\r"),
            other if other.is_control() => quoted.push_str(&format!("\\u{:04X}", u32::from(other))),
            other => quoted.push(other),
        }
    }
    quoted.push('"');
    quoted
        .parse()
        .map_err(|_| edit_error("a new value is not a TOML string"))
}

/// Replaces one value and keeps the old value's decor, which holds the spaces around it and a
/// comment after it. A missing key goes at the end of the table.
fn set_toml_value(entry: &mut dyn toml_edit::TableLike, key: &str, mut value: toml_edit::Value) {
    match entry.get_mut(key) {
        Some(toml_edit::Item::Value(old)) => {
            *value.decor_mut() = old.decor().clone();
            *old = value;
        }
        _ => {
            entry.insert(key, toml_edit::Item::Value(value));
        }
    }
}

/// Sets `command` and `args` of `[mcp_servers.<name>]` and keeps every other key, subtable,
/// and comment. `toml_edit` writes a line end after each key-value line and table header.
fn edit_toml(text: &str, name: &str, bin: &str, args: &[String]) -> Result<String, EditError> {
    let mut document = parse_toml(text).map_err(|reason| EditError { reason })?;
    let entry = document
        .get_mut(CODEX_KEY)
        .and_then(toml_edit::Item::as_table_like_mut)
        .and_then(|servers| servers.get_mut(name))
        .and_then(toml_edit::Item::as_table_like_mut)
        .ok_or_else(|| edit_error("the entry is not a table in the file"))?;
    let mut new_args = toml_edit::Array::new();
    for arg in args {
        new_args.push_formatted(basic_string(arg)?);
    }
    new_args.fmt();
    set_toml_value(entry, "command", basic_string(bin)?);
    set_toml_value(entry, "args", toml_edit::Value::Array(new_args));
    Ok(document.to_string())
}

/// The top-level keys of `expected` that `stored` lacks or holds with another value, never a
/// value. A stored entry can have more keys, because nothing records which keys `claude` adds.
pub fn holds(stored: &Value, expected: &Value) -> Result<(), Vec<String>> {
    let differ: Vec<String> = expected
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(key, value)| stored.get(key.as_str()) != Some(*value))
        .map(|(key, _)| key.clone())
        .collect();
    if differ.is_empty() {
        Ok(())
    } else {
        Err(differ)
    }
}

/// The Claude Code entry that `claude mcp add-json` gets: the original with the step 6
/// `command` and `args`, and every other key kept.
pub fn wrapped_entry(
    entry: &Value,
    bin: &str,
    audit_log: &str,
    lookup: &dyn Fn(&str) -> Option<PathBuf>,
) -> Result<(Value, Vec<String>), EditError> {
    let wrap = wrap_of(entry, audit_log, lookup)?;
    let mut wrapped = entry.clone();
    let fields = wrapped
        .as_object_mut()
        .ok_or_else(|| edit_error("the entry is not an object"))?;
    fields.insert("command".to_string(), Value::from(bin));
    fields.insert("args".to_string(), Value::from(wrap.args));
    Ok((wrapped, wrap.notes))
}

/// The longest JSON text that the app passes to `claude` as one argument. Linux limits one
/// argument to 128 KiB, and macOS limits the argument list and the environment together, so
/// this cap leaves room for the rest. The add-back sends the original, so both texts must fit.
pub const MAX_ADD_JSON_BYTES: usize = 65_536;

/// Why one row gets no checkbox. `Display` is the window text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RowBlocker {
    NameRefused,
    NoClaude,
    TooLong,
}

impl fmt::Display for RowBlocker {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RowBlocker::NameRefused => formatter.write_str(
                "The name is empty or starts with -, so claude cannot take it as a server name.",
            ),
            RowBlocker::NoClaude => formatter.write_str(
                "Cannot find claude on your PATH, so the app cannot wrap Claude Code servers.",
            ),
            RowBlocker::TooLong => formatter
                .write_str("The entry is over 64 KiB, too long for the app to pass to claude."),
        }
    }
}

fn json_len(value: &Value) -> usize {
    serde_json::to_string(value).map_or(usize::MAX, |text| text.len())
}

/// Why `claude` cannot take a Claude Code row, or the app could not add it back. `claude`
/// reads a name that starts with `-` as an option.
pub fn claude_code_blocker(
    name: &str,
    entry: &Value,
    bin: &str,
    audit_log: &str,
    lookup: &dyn Fn(&str) -> Option<PathBuf>,
) -> Option<RowBlocker> {
    if name.is_empty() || name.starts_with('-') {
        return Some(RowBlocker::NameRefused);
    }
    if lookup("claude").is_none() {
        return Some(RowBlocker::NoClaude);
    }
    let too_long = match wrapped_entry(entry, bin, audit_log, lookup) {
        Ok((wrapped, _)) => {
            json_len(&wrapped) > MAX_ADD_JSON_BYTES || json_len(entry) > MAX_ADD_JSON_BYTES
        }
        Err(_) => json_len(entry) > MAX_ADD_JSON_BYTES,
    };
    too_long.then_some(RowBlocker::TooLong)
}
