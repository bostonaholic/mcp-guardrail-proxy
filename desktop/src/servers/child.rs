use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::os::unix::ffi::OsStringExt;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use rustix::process::{Pid, Signal};

use crate::clients::shown_line;

use super::{HostEnv, WrapRefusal};

/// The PATH that the login shell printed, or the app's own PATH with a note.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoginPath {
    pub path: Option<OsString>,
    pub note: Option<String>,
}

/// Each half of the marker is one `printf` argument, so a shell that echoes its command line
/// prints no whole marker before the PATH.
const PRINT_PATH: &str = r#"printf "%s%s\n" "__MCP_GUARDRAIL_PATH__=" "$PATH""#;
const PATH_MARKER: &[u8] = b"__MCP_GUARDRAIL_PATH__=";
const FALLBACK_SHELL: &str = "/bin/sh";
const LOGIN_PATH_NOTE: &str = "The app could not read the PATH of your login shell, so it looks for programs on its own PATH.";
pub const LOGIN_SHELL_TIMEOUT: Duration = Duration::from_secs(10);

/// The PATH that `"$SHELL" -i -l` sets up, where version managers add folders. A macOS app that
/// Finder starts has a short PATH that lacks them. `-i` reads `.zshrc` and `.bashrc`.
pub fn login_path(env: &HostEnv) -> LoginPath {
    let shell = env
        .shell
        .as_deref()
        .map(Path::new)
        .filter(|shell| shell.is_absolute())
        .unwrap_or(Path::new(FALLBACK_SHELL));
    let mut command = Command::new(shell);
    command
        .args(["-i", "-l", "-c", PRINT_PATH])
        .env("HOME", &env.home);
    let printed = match run_child(&mut command, LOGIN_SHELL_TIMEOUT) {
        Ok(ChildRun {
            exit: Some(status),
            stdout: ChildOutput::Whole(stdout),
            ..
        }) if status.success() => marker_path(&stdout),
        _ => None,
    };
    match printed {
        Some(path) => LoginPath {
            path: Some(OsString::from_vec(path)),
            note: None,
        },
        None => LoginPath {
            path: env.path.clone(),
            note: Some(LOGIN_PATH_NOTE.to_string()),
        },
    }
}

/// The text after the last marker, up to the end of that line. Startup files can print before
/// it, and a startup line can hold the marker too.
fn marker_path(stdout: &[u8]) -> Option<Vec<u8>> {
    let start = stdout
        .windows(PATH_MARKER.len())
        .rposition(|window| window == PATH_MARKER)?
        + PATH_MARKER.len();
    let rest = &stdout[start..];
    let end = rest
        .iter()
        .position(|byte| *byte == b'\n')
        .unwrap_or(rest.len());
    Some(rest[..end].to_vec())
}

/// One output stream of a child: the whole text, or why the app kept none.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChildOutput {
    Whole(Vec<u8>),
    TooLong,
    Dropped,
}

/// A child's end. `exit` is `None` when the app killed it at its timeout.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChildRun {
    pub exit: Option<ExitStatus>,
    pub stdout: ChildOutput,
    pub stderr: ChildOutput,
}

/// The most bytes the app keeps of one child output stream.
const MAX_CHILD_OUTPUT: u64 = 65_536;
const CHILD_POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Runs `command` in a new session, with stdin at end of file and each output stream in an
/// unnamed temp file. It waits only for the direct child, so a descendant that keeps a stream
/// open cannot hold the scan, the wrap, or the wrap lock. At `timeout` it kills the child's
/// process group, reaps the child, and keeps no output, because the kill can stop a write in
/// the middle of a value.
pub fn run_child(command: &mut Command, timeout: Duration) -> io::Result<ChildRun> {
    let stdout = tempfile::tempfile()?;
    let stderr = tempfile::tempfile()?;
    command
        .stdin(Stdio::null())
        .stdout(stdout.try_clone()?)
        .stderr(stderr.try_clone()?);
    // SAFETY: the hook runs between fork and exec, where only async-signal-safe calls are
    // sound. `setsid` is one, and the closure allocates nothing and takes no lock. A new
    // session has no controlling terminal, so an `-i` shell cannot stop to wait for one.
    unsafe {
        command.pre_exec(|| rustix::process::setsid().map(drop).map_err(io::Error::from));
    }
    let mut child = command.spawn()?;
    let started = Instant::now();
    let exit = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {}
            Err(error) => {
                stop_child(&mut child);
                return Err(error);
            }
        }
        let waited = started.elapsed();
        if waited >= timeout {
            stop_child(&mut child);
            break None;
        }
        std::thread::sleep(CHILD_POLL_INTERVAL.min(timeout - waited));
    };
    let ended = exit.is_some();
    Ok(ChildRun {
        exit,
        stdout: kept_output(stdout, ended)?,
        stderr: kept_output(stderr, ended)?,
    })
}

/// The child leads its own process group, and the group id stays its pid until the app reaps
/// it, so the kill reaches no other process.
fn stop_child(child: &mut Child) {
    let _ = rustix::process::kill_process_group(Pid::from_child(child), Signal::KILL);
    let _ = child.wait();
}

/// The whole stream, or none of it. A cut stream could end in part of a value.
fn kept_output(mut file: File, ended: bool) -> io::Result<ChildOutput> {
    if !ended {
        return Ok(ChildOutput::Dropped);
    }
    file.seek(SeekFrom::Start(0))?;
    let mut bytes = Vec::new();
    file.take(MAX_CHILD_OUTPUT + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_CHILD_OUTPUT {
        return Ok(ChildOutput::TooLong);
    }
    Ok(ChildOutput::Whole(bytes))
}

const POLICY_OK: &[u8] = b"policy OK:";
pub const CHECK_POLICY_TIMEOUT: Duration = Duration::from_secs(10);

/// How a child ended, for a message.
pub(super) fn exit_text(exit: Option<ExitStatus>, timeout: Duration) -> String {
    match exit {
        None => format!("did not end within {} s", timeout.as_secs()),
        Some(status) => match (status.code(), status.signal()) {
            (Some(code), _) => format!("exited with status {code}"),
            (None, Some(signal)) => format!("stopped on signal {signal}"),
            (None, None) => "stopped".to_string(),
        },
    }
}

/// Install step 3 runs the same test. It stops a wrap that would point
/// every server at a binary that cannot start, such as one that macOS quarantines.
pub(super) fn check_policy(bin: &str, path: Option<&OsStr>) -> Result<(), WrapRefusal> {
    let mut command = Command::new(bin);
    command.arg("check-policy");
    if let Some(path) = path {
        command.env("PATH", path);
    }
    let run = run_child(&mut command, CHECK_POLICY_TIMEOUT).map_err(|error| {
        WrapRefusal::CheckPolicy {
            bin: bin.to_string(),
            how: format!("could not start: {error}"),
            line: None,
        }
    })?;
    let how = match (&run.exit, &run.stdout) {
        (Some(status), ChildOutput::Whole(stdout))
            if status.success() && stdout.starts_with(POLICY_OK) =>
        {
            return Ok(());
        }
        (Some(status), ChildOutput::TooLong) if status.success() => {
            "printed more than 64 KiB".to_string()
        }
        (Some(status), _) if status.success() => "did not print policy OK:".to_string(),
        (exit, _) => exit_text(*exit, CHECK_POLICY_TIMEOUT),
    };
    let line = match &run.stderr {
        ChildOutput::Whole(stderr) => shown_line(stderr, &[]),
        ChildOutput::TooLong | ChildOutput::Dropped => None,
    };
    Err(WrapRefusal::CheckPolicy {
        bin: bin.to_string(),
        how,
        line,
    })
}
