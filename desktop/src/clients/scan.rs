use std::path::Path;

use serde_json::Value;

use super::{
    CLAUDE_PROJECTS_KEY, CLAUDE_USER_KEY, CODEX_KEY, ClientFile, ClientId, FileScan, Layout,
    PROXY_BINARY, PROXY_SUFFIX, REMOTE_KEYS, RowBlocker, ServerId, ServerRow, Servers, Status,
    USER_SCOPE, file_row,
};

/// One server entry of a parsed file.
struct Entry {
    id: ServerId,
    value: Value,
    project_exists: bool,
}

/// Classifies every entry of one file, with no row blocker. The scan passes its blockers to
/// `scan_text_with`, so only the classifier tests call this form.
#[cfg(test)]
pub fn scan_text(file: &ClientFile, text: &str, folder_exists: &dyn Fn(&Path) -> bool) -> FileScan {
    scan_text_with(file, text, folder_exists, &|_, _| None)
}

/// Classifies every entry of one file. A file that does not parse, or whose server key holds
/// no table, gives one `malformed` row whose reason quotes no file text. `blocker` can take the
/// checkbox from a `wrappable` row, with its reason.
pub fn scan_text_with(
    file: &ClientFile,
    text: &str,
    folder_exists: &dyn Fn(&Path) -> bool,
    blocker: &dyn Fn(&ServerId, &Value) -> Option<RowBlocker>,
) -> FileScan {
    let entries = match entries_of(file, text, folder_exists) {
        Ok(entries) => entries,
        Err(reason) => {
            return FileScan {
                wrapped: 0,
                rows: vec![file_row(file, Status::Malformed, reason)],
            };
        }
    };
    let mut scan = FileScan::default();
    for entry in entries {
        let (status, note) = classify(&entry.value, entry.project_exists);
        if status == Status::AlreadyWrapped {
            scan.wrapped += 1;
            continue;
        }
        let blocked = match status {
            Status::Wrappable => blocker(&entry.id, &entry.value),
            _ => None,
        };
        let selectable = status == Status::Wrappable && blocked.is_none();
        let reason = blocked.map(|blocked| blocked.to_string()).or(note);
        let scope = match &entry.id.project {
            Some(project) => format!("local: {project}"),
            None => USER_SCOPE.to_string(),
        };
        scan.rows.push(ServerRow {
            client: entry.id.client.label().to_string(),
            scope,
            file: file.path.display().to_string(),
            server: entry.id.name.clone(),
            status,
            reason,
            selectable,
            id: entry.id,
        });
    }
    scan
}

fn entries_of(
    file: &ClientFile,
    text: &str,
    folder_exists: &dyn Fn(&Path) -> bool,
) -> Result<Vec<Entry>, String> {
    match file.layout {
        Layout::CodexToml => {
            let document = parse_toml(text)?;
            let servers = toml_servers(&document)?;
            Ok(user_entries(ClientId::Codex, servers))
        }
        Layout::Json { client, key } => {
            let document = parse_json(text)?;
            let servers = json_servers(&document, key)?.cloned().unwrap_or_default();
            Ok(user_entries(client, servers))
        }
        Layout::ClaudeJson => {
            let document = parse_json(text)?;
            let user = json_servers(&document, CLAUDE_USER_KEY)?
                .cloned()
                .unwrap_or_default();
            let mut entries = user_entries(ClientId::ClaudeCodeUser, user);
            for (project, servers) in claude_projects(&document)? {
                let project_exists = folder_exists(Path::new(&project));
                entries.extend(servers.into_iter().map(|(name, value)| Entry {
                    id: ServerId {
                        client: ClientId::ClaudeCodeLocal,
                        project: Some(project.clone()),
                        name,
                    },
                    value,
                    project_exists,
                }));
            }
            Ok(entries)
        }
    }
}

fn user_entries(client: ClientId, servers: Servers) -> Vec<Entry> {
    servers
        .into_iter()
        .map(|(name, value)| Entry {
            id: ServerId {
                client,
                project: None,
                name,
            },
            value,
            project_exists: true,
        })
        .collect()
}

/// A parse error names only its place: a `serde_json` or `toml_edit` message can quote the
/// value at that place, such as an `env` token.
fn not_parsed(line: usize, column: usize) -> String {
    format!("does not parse at line {line}, column {column}")
}

fn parse_json(text: &str) -> Result<Value, String> {
    serde_json::from_str(text).map_err(|error| not_parsed(error.line(), error.column()))
}

pub(super) fn parse_toml(text: &str) -> Result<toml_edit::DocumentMut, String> {
    text.parse::<toml_edit::DocumentMut>().map_err(|error| {
        let start = error.span().map_or(0, |span| span.start);
        let (line, column) = line_and_column(text, start);
        not_parsed(line, column)
    })
}

/// The 1-based line and byte column of a byte offset.
fn line_and_column(text: &str, offset: usize) -> (usize, usize) {
    let before = &text.as_bytes()[..offset.min(text.len())];
    let line = before.iter().filter(|byte| **byte == b'\n').count() + 1;
    let line_start = before
        .iter()
        .rposition(|byte| *byte == b'\n')
        .map_or(0, |index| index + 1);
    (line, before.len() - line_start + 1)
}

fn not_a_table(key: &str) -> String {
    format!("the {key} key does not hold a table of servers")
}

fn json_servers<'a>(document: &'a Value, key: &str) -> Result<Option<&'a Servers>, String> {
    match document.get(key) {
        None => Ok(None),
        Some(Value::Object(servers)) => Ok(Some(servers)),
        Some(_) => Err(not_a_table(key)),
    }
}

/// The local-scope servers of `~/.claude.json`, by project path.
fn claude_projects(document: &Value) -> Result<Vec<(String, Servers)>, String> {
    let projects = match document.get(CLAUDE_PROJECTS_KEY) {
        None => return Ok(Vec::new()),
        Some(Value::Object(projects)) => projects,
        Some(_) => return Err(not_a_table(CLAUDE_PROJECTS_KEY)),
    };
    let mut found = Vec::new();
    for (project, settings) in projects {
        match settings.get(CLAUDE_USER_KEY) {
            None => {}
            Some(Value::Object(servers)) => found.push((project.clone(), servers.clone())),
            Some(_) => {
                return Err(not_a_table(&format!(
                    "{CLAUDE_PROJECTS_KEY}.{project}.{CLAUDE_USER_KEY}"
                )));
            }
        }
    }
    Ok(found)
}

fn toml_servers(document: &toml_edit::DocumentMut) -> Result<Servers, String> {
    match document.get(CODEX_KEY) {
        None => Ok(Servers::new()),
        Some(item) => match item.as_table_like() {
            Some(servers) => Ok(servers
                .iter()
                .map(|(name, server)| (name.to_string(), toml_item_to_json(server)))
                .collect()),
            None => Err(not_a_table(CODEX_KEY)),
        },
    }
}

/// The same keys and values as JSON, so one classifier serves TOML and JSON files.
fn toml_item_to_json(item: &toml_edit::Item) -> Value {
    match item {
        toml_edit::Item::None => Value::Null,
        toml_edit::Item::Value(value) => toml_value_to_json(value),
        toml_edit::Item::Table(table) => Value::Object(
            table
                .iter()
                .map(|(key, item)| (key.to_string(), toml_item_to_json(item)))
                .collect(),
        ),
        toml_edit::Item::ArrayOfTables(tables) => Value::Array(
            tables
                .iter()
                .map(|table| {
                    Value::Object(
                        table
                            .iter()
                            .map(|(key, item)| (key.to_string(), toml_item_to_json(item)))
                            .collect(),
                    )
                })
                .collect(),
        ),
    }
}

fn toml_value_to_json(value: &toml_edit::Value) -> Value {
    match value {
        toml_edit::Value::String(text) => Value::String(text.value().clone()),
        toml_edit::Value::Integer(number) => Value::from(*number.value()),
        toml_edit::Value::Float(number) => {
            serde_json::Number::from_f64(*number.value()).map_or(Value::Null, Value::Number)
        }
        toml_edit::Value::Boolean(flag) => Value::Bool(*flag.value()),
        toml_edit::Value::Datetime(time) => Value::String(time.value().to_string()),
        toml_edit::Value::Array(items) => {
            Value::Array(items.iter().map(toml_value_to_json).collect())
        }
        toml_edit::Value::InlineTable(table) => Value::Object(
            table
                .iter()
                .map(|(key, value)| (key.to_string(), toml_value_to_json(value)))
                .collect(),
        ),
    }
}

pub(super) fn is_proxy_command(command: &str) -> bool {
    command == PROXY_BINARY || command.ends_with(PROXY_SUFFIX)
}

/// `Some` only for a list of strings.
pub(super) fn string_list(value: Option<&Value>) -> Option<Vec<&str>> {
    value?.as_array()?.iter().map(Value::as_str).collect()
}

/// The `already wrapped` test of `INSTALL.md` step 5.2.
pub fn is_already_wrapped(entry: &Value) -> bool {
    let proxy = entry
        .get("command")
        .and_then(Value::as_str)
        .is_some_and(is_proxy_command);
    let wrapped_args = string_list(entry.get("args")).is_some_and(|args| {
        args.first() == Some(&"proxy")
            && args
                .iter()
                .position(|arg| *arg == "--")
                .is_some_and(|dashes| dashes + 1 < args.len())
    });
    proxy && wrapped_args
}

fn is_remote(entry: &Value) -> bool {
    let typed_remote = entry
        .get("type")
        .is_some_and(|kind| kind.as_str() != Some("stdio"));
    let url_only =
        entry.get("command").is_none() && REMOTE_KEYS.iter().any(|key| entry.get(*key).is_some());
    typed_remote || url_only
}

fn is_disabled(entry: &Value) -> bool {
    entry.get("enabled") == Some(&Value::Bool(false))
        || entry.get("disabled") == Some(&Value::Bool(true))
}

/// The `malformed` rules of `INSTALL.md` step 5.2, in order. The note names keys, never values.
fn malformed_note(entry: &Value) -> Option<&'static str> {
    let Some(command) = entry.get("command") else {
        return Some("no command and no remote key");
    };
    let Some(command) = command.as_str() else {
        return Some("command is not a string");
    };
    if entry.get("args").is_some() && string_list(entry.get("args")).is_none() {
        return Some("args is not a list of strings");
    }
    let bad_env_key = entry
        .get("env")
        .and_then(Value::as_object)
        .is_some_and(|env| env.keys().any(|key| key.is_empty() || key.contains('=')));
    if bad_env_key {
        return Some("an env key is empty or holds =");
    }
    if is_proxy_command(command) {
        return Some("runs the proxy binary in another form");
    }
    None
}

/// The status of `INSTALL.md` step 5.2, checked in its order, with a note for the reason.
fn classify(entry: &Value, project_exists: bool) -> (Status, Option<String>) {
    if is_already_wrapped(entry) {
        return (Status::AlreadyWrapped, None);
    }
    if is_remote(entry) {
        return (Status::Remote, None);
    }
    if is_disabled(entry) {
        return (Status::Disabled, None);
    }
    if !project_exists {
        return (Status::Disabled, Some("project folder gone".to_string()));
    }
    match malformed_note(entry) {
        Some(note) => (Status::Malformed, Some(note.to_string())),
        None => (Status::Wrappable, None),
    }
}

/// What a fresh read of a client file holds for one requested server.
pub enum Found {
    /// The file does not parse, or its server key holds no table. The text names only a key or
    /// a place in the file.
    NotParsed(String),
    Missing,
    Entry {
        status: Status,
        value: Value,
    },
}

/// The entry of `id` in `text`, classified as the scan classifies it.
pub fn find_entry(
    file: &ClientFile,
    text: &str,
    id: &ServerId,
    folder_exists: &dyn Fn(&Path) -> bool,
) -> Found {
    let entries = match entries_of(file, text, folder_exists) {
        Ok(entries) => entries,
        Err(reason) => return Found::NotParsed(reason),
    };
    match entries.into_iter().find(|entry| entry.id == *id) {
        None => Found::Missing,
        Some(entry) => Found::Entry {
            status: classify(&entry.value, entry.project_exists).0,
            value: entry.value,
        },
    }
}
