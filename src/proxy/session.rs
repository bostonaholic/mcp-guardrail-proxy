use std::future::{Future, pending};
use std::io;
use std::process::{ExitStatus, Stdio};
use std::time::Duration;

use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command};
use tokio::sync::mpsc;
use tokio::time::{Instant, sleep_until};

use crate::machines::framer::{LineEnd, LineFramer};
use crate::machines::session::{
    SessionEffect, SessionEvent, SessionLifecycle, SessionOutcome, SessionPhase,
};
use crate::machines::splitter::LineSplitter;
use crate::protocol::{JsonRpcMessage, JsonRpcResponse, encode_frame, parse_error_response};
use crate::telemetry::SharedLineWriter;

use super::{
    CHILD_EXIT_GRACE, Interceptor, MAX_FRAME_BYTES, MAX_STDERR_LINE_BYTES, PIPE_DRAIN_GRACE,
    PIPE_STILL_OPEN_DIAGNOSTIC, ProxyConfig, ProxyError, Verdict, WRITER_QUEUE_LINES,
    invalid_request,
};

/// Runs a session over the process's own stdin and stdout.
pub async fn run_stdio_proxy(config: ProxyConfig) -> Result<ExitStatus, ProxyError> {
    run_proxy_with_io(config, tokio::io::stdin(), tokio::io::stdout()).await
}

/// Spawns the upstream command and relays between it and the host until the session ends.
///
/// The session ends at host EOF (the child then gets stdin EOF and 5 s to exit before it is
/// killed) or when the child exits, whichever comes first. Child output is then drained for at
/// most `PIPE_DRAIN_GRACE`, and every queued host line is written before the return. Returns
/// `ChildExited` when a forward write to the child failed, and `Io` when host IO failed.
pub async fn run_proxy_with_io<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    config: ProxyConfig,
    host_in: R,
    host_out: W,
) -> Result<ExitStatus, ProxyError> {
    let ProxyConfig {
        session_id,
        upstream_command,
        engine,
        audit_sink,
        approval_broker,
        stderr,
    } = config;
    let mut child = spawn_upstream(&upstream_command)?;
    let pipes = ChildPipes::take(&mut child);
    let interceptor = Interceptor::new(
        session_id,
        engine,
        audit_sink,
        approval_broker,
        stderr.clone(),
    );
    let (queue, queued_lines) = mpsc::channel(WRITER_QUEUE_LINES);
    let tasks = SessionTasks {
        input: Some(Box::pin(read_host_input(
            host_in,
            pipes.stdin,
            interceptor,
            queue.clone(),
        ))),
        relays: Some(Box::pin(relay_child_output(
            pipes.stdout,
            pipes.stderr,
            queue,
            &stderr,
        ))),
        writer: Some(Box::pin(write_host_output(queued_lines, host_out))),
    };
    run_session(&mut child, tasks, &stderr).await
}

fn spawn_upstream(command: &[String]) -> Result<Child, ProxyError> {
    let (program, args) = command.split_first().ok_or_else(|| {
        ProxyError::Spawn(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the upstream command is empty",
        ))
    })?;
    Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|error| {
            ProxyError::Spawn(io::Error::new(error.kind(), format!("{program}: {error}")))
        })
}

/// The child's three piped standard streams, moved out of the `Child`.
struct ChildPipes {
    stdin: ChildStdin,
    stdout: ChildStdout,
    stderr: ChildStderr,
}

impl ChildPipes {
    fn take(child: &mut Child) -> Self {
        Self {
            stdin: child.stdin.take().expect("child stdin is piped"),
            stdout: child.stdout.take().expect("child stdout is piped"),
            stderr: child.stderr.take().expect("child stderr is piped"),
        }
    }
}

/// The session's running tasks; a task is dropped, or finished, when its slot is empty.
///
/// The input task and the relays hold the only queue senders, so the writer's queue closes
/// once both slots are empty.
struct SessionTasks<I, R, W> {
    input: Option<I>,
    relays: Option<R>,
    writer: Option<W>,
}

/// The faults behind a [`SessionOutcome`].
#[derive(Default)]
struct SessionFaults {
    status: Option<ExitStatus>,
    host_input: Option<io::Error>,
    host_output: Option<io::Error>,
    child_wait: Option<io::Error>,
}

impl SessionFaults {
    fn into_result(self, outcome: SessionOutcome) -> Result<ExitStatus, ProxyError> {
        const PROVEN: &str = "SessionLifecycle: each outcome has what it reports";
        match outcome {
            SessionOutcome::Clean => Ok(self.status.expect(PROVEN)),
            SessionOutcome::ChildRefusedInput => {
                Err(ProxyError::ChildExited(self.status.expect(PROVEN).code()))
            }
            SessionOutcome::HostInputFailed => Err(self.host_input.expect(PROVEN).into()),
            SessionOutcome::HostOutputFailed => Err(self.host_output.expect(PROVEN).into()),
            SessionOutcome::ChildWaitFailed => Err(self.child_wait.expect(PROVEN).into()),
        }
    }
}

/// Runs the tasks until `SessionLifecycle` finishes. The machine decides; this loop only turns
/// task completions into events and carries out the effects.
async fn run_session<I, R, W>(
    child: &mut Child,
    mut tasks: SessionTasks<I, R, W>,
    stderr: &SharedLineWriter,
) -> Result<ExitStatus, ProxyError>
where
    I: Future<Output = io::Result<SessionEvent>> + Unpin,
    R: Future<Output = ()> + Unpin,
    W: Future<Output = io::Result<()>> + Unpin,
{
    let mut session = SessionLifecycle::new();
    let mut faults = SessionFaults::default();
    let mut deadline = None;
    loop {
        let event = tokio::select! {
            ended = run_to_end(&mut tasks.input) => ended.unwrap_or_else(|error| {
                faults.host_input = Some(error);
                SessionEvent::HostReadFailed
            }),
            () = run_to_end(&mut tasks.relays) => SessionEvent::RelaysFinished,
            written = run_to_end(&mut tasks.writer) => match written {
                Ok(()) => SessionEvent::WriterDrained,
                Err(error) => {
                    faults.host_output = Some(error);
                    SessionEvent::WriterFailed
                }
            },
            waited = child.wait(), if session.child_running() => match waited {
                Ok(status) => {
                    faults.status = Some(status);
                    SessionEvent::ChildExited
                }
                Err(error) => {
                    faults.child_wait = Some(error);
                    SessionEvent::ChildWaitFailed
                }
            },
            () = expire(deadline) => SessionEvent::TimerElapsed,
        };
        let phase_before = session.phase();
        match session.on(event) {
            SessionEffect::None => {}
            SessionEffect::StopInput => tasks.input = None,
            SessionEffect::KillChild => kill_child(child, &mut session, &mut faults),
            SessionEffect::StopInputAndKill => {
                tasks.input = None;
                kill_child(child, &mut session, &mut faults);
            }
            SessionEffect::AbandonRelays => {
                tasks.relays = None;
                write_diagnostic(stderr, PIPE_STILL_OPEN_DIAGNOSTIC);
            }
        }
        if let Some(outcome) = session.outcome() {
            return faults.into_result(outcome);
        }
        if session.phase() != phase_before {
            deadline = phase_time_limit(session.phase()).map(|limit| Instant::now() + limit);
        }
    }
}

/// Awaits the task in `slot` and empties the slot; an empty slot pends forever.
async fn run_to_end<T: Future + Unpin>(slot: &mut Option<T>) -> T::Output {
    let Some(task) = slot else {
        return pending().await;
    };
    let output = task.await;
    *slot = None;
    output
}

/// Sleeps until `deadline`; without one, pends forever.
async fn expire(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => sleep_until(deadline).await,
        None => pending().await,
    }
}

/// How long the session may stay in `phase`, for the phases that have a timer.
fn phase_time_limit(phase: SessionPhase) -> Option<Duration> {
    match phase {
        SessionPhase::ExitGrace => Some(CHILD_EXIT_GRACE),
        SessionPhase::Draining => Some(PIPE_DRAIN_GRACE),
        SessionPhase::Relaying
        | SessionPhase::Killing
        | SessionPhase::Flushing
        | SessionPhase::Finished => None,
    }
}

/// Sends the kill; a failure counts as losing the child, which `kill_on_drop` then covers.
fn kill_child(child: &mut Child, session: &mut SessionLifecycle, faults: &mut SessionFaults) {
    if let Err(error) = child.start_kill() {
        faults.child_wait = Some(error);
        session.on(SessionEvent::ChildWaitFailed);
    }
}

/// Reads host frames, judges each, and forwards it or queues its reply, until input ends.
///
/// Returning drops `child_stdin`, which is the child's EOF. A write to the child can block
/// here for as long as the child does not read; the session drops this task when it must stop.
async fn read_host_input<R: AsyncRead + Unpin>(
    host_in: R,
    mut child_stdin: ChildStdin,
    mut interceptor: Interceptor,
    queue: mpsc::Sender<Vec<u8>>,
) -> io::Result<SessionEvent> {
    let mut reader = BufReader::new(host_in);
    let mut framer = LineFramer::new(MAX_FRAME_BYTES);
    loop {
        let verdict = match read_capped_line(&mut reader, &mut framer).await? {
            LineEnd::Eof => return Ok(SessionEvent::HostEof),
            LineEnd::Oversize => Verdict::Reply(invalid_request(&format!(
                "frame exceeds {MAX_FRAME_BYTES} bytes"
            ))),
            LineEnd::Complete => {
                let line = framer.line();
                let frame = line.strip_suffix(b"\r").unwrap_or(line);
                if frame.is_empty() {
                    continue;
                }
                match std::str::from_utf8(frame) {
                    Ok(text) => interceptor.handle_host_line(text),
                    Err(error) => Verdict::Reply(parse_error_response(&error.to_string())),
                }
            }
        };
        match verdict {
            Verdict::Forward(frame) => {
                let mut bytes = frame.into_bytes();
                bytes.push(b'\n');
                if child_stdin.write_all(&bytes).await.is_err() {
                    return Ok(SessionEvent::ForwardFailed);
                }
            }
            Verdict::Reply(response) => {
                if queue.send(encode_reply(response)).await.is_err() {
                    // The writer is gone, so the session is about to drop this task.
                    return pending().await;
                }
            }
        }
    }
}

fn encode_reply(response: JsonRpcResponse) -> Vec<u8> {
    encode_frame(&JsonRpcMessage::Response(response)).into_bytes()
}

/// Reads through the end of the next line, never holding more than the framer's cap of it.
pub(crate) async fn read_capped_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    framer: &mut LineFramer,
) -> io::Result<LineEnd> {
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return Ok(framer.finish());
        }
        let (consumed, end) = framer.push(available);
        reader.consume(consumed);
        if let Some(end) = end {
            return Ok(end);
        }
    }
}

/// Relays both child pipes. This future holds its queue sender until both relays end, so the
/// writer's queue cannot close while either one runs, as `WriterDrains` in the spec requires.
async fn relay_child_output(
    stdout: ChildStdout,
    child_stderr: ChildStderr,
    queue: mpsc::Sender<Vec<u8>>,
    stderr: &SharedLineWriter,
) {
    tokio::join!(
        relay_child_stdout(stdout, &queue, stderr),
        relay_child_stderr(child_stderr, stderr),
    );
}

/// Queues each child stdout line, as raw bytes, for host output.
async fn relay_child_stdout(
    stdout: ChildStdout,
    queue: &mpsc::Sender<Vec<u8>>,
    stderr: &SharedLineWriter,
) {
    let mut reader = BufReader::new(stdout);
    let mut framer = LineFramer::new(MAX_FRAME_BYTES);
    loop {
        let host_line = match read_capped_line(&mut reader, &mut framer).await {
            Ok(LineEnd::Complete) => framer.take_line(),
            Ok(LineEnd::Oversize) => encode_reply(invalid_request(&format!(
                "upstream line exceeds {MAX_FRAME_BYTES} bytes"
            ))),
            Ok(LineEnd::Eof) => return,
            Err(error) => {
                write_diagnostic(
                    stderr,
                    &format!("mcp-guardrail-proxy: child stdout relay stopped: {error}"),
                );
                return;
            }
        };
        if queue.send(host_line).await.is_err() {
            return;
        }
    }
}

/// Copies child stderr lines to the proxy's stderr, splitting lines over `MAX_STDERR_LINE_BYTES`.
///
/// Bytes pass through unchanged, so a split can cut a multi-byte UTF-8 character.
async fn relay_child_stderr(child_stderr: ChildStderr, stderr: &SharedLineWriter) {
    let mut reader = BufReader::new(child_stderr);
    let mut splitter = LineSplitter::new(MAX_STDERR_LINE_BYTES);
    let mut relay = |line: &[u8]| write_relayed_line(stderr, line);
    loop {
        let available = match reader.fill_buf().await {
            Ok(available) => available,
            Err(error) => {
                write_diagnostic(
                    stderr,
                    &format!("mcp-guardrail-proxy: child stderr relay stopped: {error}"),
                );
                return;
            }
        };
        if available.is_empty() {
            splitter.finish(&mut relay);
            return;
        }
        let consumed = available.len();
        splitter.push(available, &mut relay);
        reader.consume(consumed);
    }
}

fn write_relayed_line(stderr: &SharedLineWriter, line: &[u8]) {
    // Keep draining on a failed write, so the child never blocks on a full stderr pipe.
    let _ = stderr.write_line(line);
}

fn write_diagnostic(stderr: &SharedLineWriter, message: &str) {
    // A diagnostic about the proxy's own stderr has nowhere else to go.
    let _ = stderr.write_line(message.as_bytes());
}

/// The single owner of host output: writes and flushes each queued line until the queue closes.
async fn write_host_output<W: AsyncWrite + Unpin>(
    mut queued_lines: mpsc::Receiver<Vec<u8>>,
    mut host_out: W,
) -> io::Result<()> {
    while let Some(mut line) = queued_lines.recv().await {
        line.push(b'\n');
        host_out.write_all(&line).await?;
        host_out.flush().await?;
    }
    Ok(())
}
