use super::*;

/// A stub row that ends as its name says. `panic-late` makes its kept copy first.
fn stub_end(id: &ServerId, slot: &mut Option<PathBuf>, kept: &Path) -> RowEnd {
    let name = id.name.as_str();
    if name.starts_with("panic-early") {
        panic!("panic text that quotes {SECRET}");
    }
    if name.starts_with("panic-late") {
        fs::write(kept, CURSOR_TEXT).expect("write the stub kept copy");
        *slot = Some(kept.to_path_buf());
        panic!("panic text that quotes {SECRET}");
    }
    let (outcome, unrecovered) = match name.split('-').next() {
        Some("wrapped") => (Outcome::Wrapped, false),
        Some("before") => (Outcome::Failed, false),
        Some("lost") => (Outcome::Failed, true),
        _ => (Outcome::Skipped, false),
    };
    RowEnd {
        outcome,
        message: format!("stub end of {name}"),
        unrecovered,
    }
}

/// A Cursor file, a Windsurf file, and a Gemini file that links to the Cursor file.
fn stop_sandbox() -> Sandbox {
    let sb = sandbox();
    let cursor = sb.put(CURSOR, CURSOR_TEXT);
    sb.put(WINDSURF, WINDSURF_TEXT);
    fs::create_dir_all(sb.home.join(".gemini")).expect("create the Gemini folder");
    symlink(&cursor, sb.home.join(".gemini/settings.json")).expect("link Gemini to Cursor");
    sb
}

fn run_stub_rows(sb: &Sandbox, rows: &[ServerId]) -> (Vec<WrapResult>, Vec<String>) {
    let env = sb.env();
    let kept = sb.kept_copy(CURSOR);
    let mut ran = Vec::new();
    let results = run_rows(&env, rows, &mut |id, slot| {
        ran.push(id.name.clone());
        stub_end(id, slot, &kept)
    });
    (results, ran)
}

fn ends(results: &[WrapResult]) -> Vec<(String, Outcome)> {
    results
        .iter()
        .map(|result| (result.id.name.clone(), result.outcome))
        .collect()
}

fn end_of(name: &str, outcome: Outcome) -> (String, Outcome) {
    (name.to_string(), outcome)
}

fn message_of(results: &[WrapResult], name: &str) -> String {
    results
        .iter()
        .find(|result| result.id.name == name)
        .map(|result| result.message.clone())
        .unwrap_or_default()
}

#[test]
fn each_row_end_decides_if_later_rows_of_its_file_run() {
    let sb = stop_sandbox();
    let (results, ran) = run_stub_rows(
        &sb,
        &[
            server(ClientId::Cursor, "wrapped-1"),
            server(ClientId::Cursor, "before-2"),
            server(ClientId::Cursor, "wrapped-3"),
        ],
    );
    assert_eq!(
        ends(&results),
        vec![
            end_of("wrapped-1", Outcome::Wrapped),
            end_of("before-2", Outcome::Failed),
            end_of("wrapped-3", Outcome::Wrapped),
        ],
        "a confirmed end and a failure before the change let later rows of the file run"
    );
    assert_eq!(ran, ["wrapped-1", "before-2", "wrapped-3"], "every row ran");

    let sb = stop_sandbox();
    let (results, ran) = run_stub_rows(
        &sb,
        &[
            server(ClientId::Cursor, "lost-1"),
            server(ClientId::Cursor, "wrapped-2"),
            server(ClientId::Windsurf, "wrapped-3"),
            server(ClientId::Cursor, "wrapped-4"),
        ],
    );
    assert_eq!(
        ends(&results),
        vec![
            end_of("lost-1", Outcome::Failed),
            end_of("wrapped-2", Outcome::Skipped),
            end_of("wrapped-3", Outcome::Wrapped),
            end_of("wrapped-4", Outcome::Skipped),
        ],
        "an unrecovered end skips later rows of its file, and rows of other files run"
    );
    assert_eq!(ran, ["lost-1", "wrapped-3"], "only rows of other files ran");
    let skipped = message_of(&results, "wrapped-2");
    assert!(
        skipped.contains(STOPPED_FILE) && skipped.ends_with(STOPPED_FILE_END),
        "the skip message: {skipped}"
    );

    let sb = stop_sandbox();
    let (results, ran) = run_stub_rows(
        &sb,
        &[
            server(ClientId::Cursor, "lost-1"),
            server(ClientId::GeminiCli, "wrapped-2"),
        ],
    );
    assert_eq!(
        ends(&results),
        vec![
            end_of("lost-1", Outcome::Failed),
            end_of("wrapped-2", Outcome::Skipped),
        ],
        "two listed paths that resolve to one real file share the stop"
    );
    assert_eq!(ran, ["lost-1"], "the linked file's row did not run");

    let sb = stop_sandbox();
    let (results, ran) = run_stub_rows(
        &sb,
        &[
            server(ClientId::Cursor, "panic-early-1"),
            server(ClientId::Windsurf, "wrapped-2"),
            server(ClientId::Cursor, "wrapped-3"),
        ],
    );
    assert_eq!(
        ends(&results),
        vec![
            end_of("panic-early-1", Outcome::Failed),
            end_of("wrapped-2", Outcome::Wrapped),
            end_of("wrapped-3", Outcome::Skipped),
        ],
        "a panic fails its row and stops its file"
    );
    assert_eq!(
        ran,
        ["panic-early-1", "wrapped-2"],
        "rows of other files still ran"
    );
    let panicked = message_of(&results, "panic-early-1");
    assert!(
        panicked.contains("no change")
            && !panicked.contains("panic text")
            && !panicked.contains(SECRET),
        "a panic before the kept copy: the no-change text, with no panic text: {panicked}"
    );

    let sb = stop_sandbox();
    let kept = sb.kept_copy(CURSOR);
    let (results, _) = run_stub_rows(&sb, &[server(ClientId::Cursor, "panic-late-1")]);
    assert_eq!(
        ends(&results),
        vec![end_of("panic-late-1", Outcome::Failed)],
        "a panic after the kept copy fails its row"
    );
    let panicked = message_of(&results, "panic-late-1");
    assert!(
        panicked.contains(&kept.display().to_string())
            && !panicked.contains("panic text")
            && !panicked.contains(SECRET),
        "a panic after the kept copy: the message names it, with no panic text: {panicked}"
    );
    assert!(
        kept.exists(),
        "a panic after the kept copy: the kept copy stays"
    );

    let sb = stop_sandbox();
    let (results, _) = run_stub_rows(
        &sb,
        &[
            server(ClientId::Windsurf, "wrapped-1"),
            server(ClientId::Cursor, "wrapped-2"),
            server(ClientId::Windsurf, "wrapped-3"),
        ],
    );
    assert_eq!(
        ends(&results),
        vec![
            end_of("wrapped-1", Outcome::Wrapped),
            end_of("wrapped-2", Outcome::Wrapped),
            end_of("wrapped-3", Outcome::Wrapped),
        ],
        "the results come in request order"
    );

    let sb = stop_sandbox();
    let lock = Mutex::new(());
    let (results, _) = {
        let _running = lock.try_lock().expect("take the wrap lock");
        run_stub_rows(&sb, &[server(ClientId::Cursor, "panic-early-1")])
    };
    assert_eq!(
        ends(&results),
        vec![end_of("panic-early-1", Outcome::Failed)],
        "after a row panic, the call loop returns its results"
    );
    assert_eq!(
        wrap_request(&lock, &sb.env(), &[], SECS).map(|report| report.results.len()),
        Ok(0),
        "after a row panic, a second call gets the lock"
    );
}
