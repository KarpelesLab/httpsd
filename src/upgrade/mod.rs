//! Seamless binary upgrades: hand a running server's sockets to a new process.
//!
//! An [`Upgrade`] handle is shared by every [`Server`](crate::Server) in a
//! process. When it is time to switch to a new binary (typically after an
//! auto-updater installed one), the old process hands the new one its listening
//! sockets over an IPC channel. The new process starts serving on the very same
//! sockets, so no connection attempt is ever refused, and the old process stops
//! accepting only once the new one is up.
//!
//! Open HTTP/1 and HTTP/2 connections (plain and TLS) move too: every TCP
//! runtime ([`Server::run`](crate::Server::run), `run_mio`, `run_tokio`) hands
//! each one over at its next quiescent point — no request in progress, nothing
//! left to send — together with its TLS session and any input already read,
//! and the new process carries on serving it. The client notices nothing: its
//! next request on the same connection is answered by the new binary. A
//! connection that is busy (a long response still streaming) is handed over
//! once that response is done; one that cannot be handed over (still busy at
//! the [migration timeout](Upgrade::set_migration_timeout), or HTTP/2 when the
//! new process does not announce it can import HTTP/2) is finished by the
//! old process (spawn mode) or closed (exec mode).
//!
//! HTTP/3 connections ([`Server::run_h3`](crate::Server::run_h3)) move as well,
//! each as soon as it is idle. The processes share the UDP socket; in spawn
//! mode the new process forwards the datagrams of the old one's connections
//! back to it until they have moved, so a response in flight completes. An
//! old HTTP/3 server stops once it has no connection left. In spawn mode a
//! connection still busy at the migration timeout is finished by the old
//! process (and still moves if it becomes idle), up to the [HTTP/3 drain
//! timeout](Upgrade::set_h3_drain_timeout); connections left then are closed
//! and their clients reconnect. In exec mode the old server refuses new
//! requests meanwhile (clients retry them) and closes the connections still
//! busy at the migration timeout.
//!
//! Two ways to start the new process:
//!
//! * [`spawn_with`](Upgrade::spawn_with) — **alongside**. The new process gets a
//!   Unix socket to the old one; the descriptors travel over it. Once the new
//!   process reports it is serving, it is on [probation](Upgrade::set_probation)
//!   (10 s by default): the old process stops accepting — the new one takes
//!   the new connections — but keeps serving its open connections and keeps
//!   its sockets. If the new process fails meanwhile (it exits, gives up, or
//!   a [health check](Upgrade::set_health_check) fails), it is stopped and
//!   the old process resumes accepting at once: the upgrade is **rolled
//!   back** and `spawn_with` returns an error, so a crashing binary takes the
//!   service down for no longer than it takes to notice. Past the probation
//!   the old process hands over its connections as they become idle,
//!   finishes the rest and its `run*` calls return. If the new process fails
//!   to start or never reports ready, the old one simply carries on serving.
//!   The PID changes.
//! * [`exec_with`](Upgrade::exec_with) — **in place**. The old process stops
//!   accepting (the sockets stay open, so new connections wait in the kernel
//!   backlog), collects its connections as they become idle, writes the
//!   handover state to an anonymous file and `exec`s the new binary, which
//!   inherits the descriptors. The PID is kept (friendly to service managers
//!   that track it). There is **no rollback**: once `exec` succeeded the old
//!   image is gone, so a new binary that crashes afterwards leaves the
//!   service down until something restarts it. Prefer `spawn_with` when
//!   rollback matters.
//!
//! On the receiving side the new process calls [`Upgrade::from_env`] early in
//! `main` and attaches the handle to its servers with
//! [`Server::upgrade`](crate::Server::upgrade). Each server then picks up the
//! inherited socket matching its role and address instead of binding a fresh
//! one; once every inherited socket has been claimed the old process is told
//! the new one is ready. A new process that cannot serve after all (say a
//! startup step after its servers came up failed) can say so with
//! [`Upgrade::abort`] before exiting.
//!
//! The handle is independent of any updater. With
//! [rsupd](https://crates.io/crates/rsupd), wire it into the restart hook:
//!
//! ```no_run
//! # #[cfg(feature = "rt-threadpool")]
//! # fn main() -> httpsd::Result<()> {
//! use httpsd::upgrade::Upgrade;
//!
//! // First thing in main: pick up the sockets of the process we replace, if any.
//! let upgrade = Upgrade::from_env()?;
//!
//! // In the updater's restart hook (rsupd: `UpdaterBuilder::on_restart`):
//! let hook = {
//!     let upgrade = upgrade.clone();
//!     move |program: std::path::PathBuf| -> httpsd::Result<()> {
//!         // rsupd: `upgrade.spawn_with(|env| restart.startup_delay(0).envs(env).spawn())`
//!         // Blocks through the probation: `Err` if the new binary failed and
//!         // this process went back to serving.
//!         upgrade.spawn_with(|env| std::process::Command::new(program).envs(env).spawn())
//!     }
//! };
//! # let _ = hook;
//!
//! httpsd::Server::bind("0.0.0.0:8080")?
//!     .serve_dir(".")
//!     .upgrade(upgrade)
//!     .run()
//! # }
//! # #[cfg(not(feature = "rt-threadpool"))]
//! # fn main() {}
//! ```
//!
//! # Protocol
//!
//! Old and new process usually run different httpsd versions, so the handover
//! stream is versioned and forward compatible: frames of unknown kinds are
//! skipped (closing their descriptors). The descriptors travel as `SCM_RIGHTS`
//! over the socket (spawn mode) or are inherited across `exec` (exec mode); the
//! location of the channel is passed to the new process in the [`ENV`]
//! environment variable. In spawn mode the old process only sends connections
//! once the new one has announced (in its ready message) that it takes them.
//!
//! A handed-over TLS connection carries its live traffic keys over that
//! channel; the buffers holding them are wiped after use.
//!
//! Unix only.

// Without a runtime nothing registers servers, leaving the run bookkeeping
// unused; the public handover API still compiles.
#![cfg_attr(
    not(any(
        feature = "rt-threadpool",
        feature = "rt-tokio",
        feature = "rt-mio",
        feature = "h3"
    )),
    allow(dead_code)
)]

mod quic;
mod sys;
pub(crate) mod wire;

use std::collections::{HashSet, VecDeque};
use std::fs::File;
use std::io::{Read, Seek};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::{AsFd, AsRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::process::Child;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use crate::error::{Error, Result};
use crate::rt::Shutdown;

pub(crate) use wire::Role;
use wire::{FrameReader, SecretBuf, bad, kind};

/// The environment variable that tells a new process where its handover state
/// is: `sock:<fd>` (spawn mode) or `file:<fd>` (exec mode). Consumed (and
/// removed) by [`Upgrade::from_env`].
pub const ENV: &str = "HTTPSD_UPGRADE";

/// How long [`Upgrade::spawn_with`] waits for the new process to report ready,
/// unless changed with [`Upgrade::set_ready_timeout`].
pub const DEFAULT_READY_TIMEOUT: Duration = Duration::from_secs(60);

/// How long open connections are given to reach a point where they can be
/// handed over, unless changed with [`Upgrade::set_migration_timeout`].
pub const DEFAULT_MIGRATION_TIMEOUT: Duration = Duration::from_secs(30);

/// Spawn mode: how long the old process keeps serving HTTP/3 connections that
/// never became idle enough to move, unless changed with
/// [`Upgrade::set_h3_drain_timeout`].
pub const DEFAULT_H3_DRAIN_TIMEOUT: Duration = Duration::from_secs(600);

/// Spawn mode: how long the new process is on probation once it reports
/// ready, unless changed with [`Upgrade::set_probation`]. Long enough for a
/// binary that crashes on its first requests, or fails its health check, to
/// be caught; short enough not to hold the upgrade up.
pub const DEFAULT_PROBATION: Duration = Duration::from_secs(10);

/// How often the [health check](Upgrade::set_health_check) runs during the
/// probation, unless changed with [`Upgrade::set_health_check_interval`].
pub const DEFAULT_HEALTH_CHECK_INTERVAL: Duration = Duration::from_secs(1);

/// How long the new process waits for the old one to send its sockets.
const RECEIVE_TIMEOUT: Duration = Duration::from_secs(30);
/// Poll interval while waiting for the new process (to notice it exiting).
const READY_POLL: Duration = Duration::from_millis(100);
/// Spawn mode: how long sending one connection to the new process may block
/// before the handover of connections is abandoned.
const CONN_SEND_TIMEOUT: Duration = Duration::from_secs(5);
/// Spawn mode, rolling back: how long a new process that failed its
/// probation is given to exit after `SIGTERM`, before `SIGKILL`.
const TERM_GRACE: Duration = Duration::from_secs(2);
/// Longest `ABORT` reason kept.
const MAX_ABORT_REASON: usize = 1024;

/// How long one run of the [health check](Upgrade::set_health_check) may
/// take before it counts as failed, unless changed with
/// [`Upgrade::set_health_check_timeout`].
pub const DEFAULT_HEALTH_CHECK_TIMEOUT: Duration = Duration::from_secs(5);

/// A user-supplied health check, run during the probation.
type HealthCheck = Arc<dyn Fn() -> std::result::Result<(), String> + Send + Sync>;

/// A handle coordinating seamless upgrades for every server of this process.
/// Cheap to clone; all clones share one state. See the [module docs](self).
#[derive(Clone, Default)]
pub struct Upgrade {
    inner: Arc<Inner>,
}

#[derive(Default)]
struct Inner {
    state: Mutex<State>,
    /// Signalled whenever a run ends or the phase changes.
    cond: Condvar,
    /// Fast path for [`ConnPort::status`]: whether `State::migrate` is set.
    migrating: AtomicBool,
}

#[derive(Default)]
struct State {
    /// Whether this process was started by a handover.
    upgraded: bool,
    /// httpsd version of the process we replaced, if known.
    prev_version: Option<String>,
    /// Inherited sockets not yet claimed by a server.
    inherited: Vec<Listener>,
    /// Spawn mode: our channel to the process we replace (READY goes there).
    prev: Option<UnixStream>,
    /// Spawn mode: what was read from `prev` past the listeners, for the
    /// thread that receives connections once READY is sent.
    prev_rest: Option<(FrameReader, VecDeque<OwnedFd>)>,
    ready_sent: bool,
    /// Spawn mode, new process: the old process finished handing over (DONE,
    /// or its channel closed). Until then this process must not be handed
    /// over in turn — the old one still relies on it (e.g. to forward HTTP/3
    /// datagrams).
    prev_finished: bool,
    /// Sockets of this process's running servers, by run id.
    listeners: Vec<(u64, Listener)>,
    /// Running servers and their shutdown handles.
    runs: Vec<(u64, Shutdown)>,
    next_run: u64,
    phase: Phase,
    ready_timeout: Option<Duration>,
    migration_timeout: Option<Duration>,
    h3_drain_timeout: Option<Duration>,
    probation: Option<Duration>,
    health_check: Option<HealthCheck>,
    health_check_interval: Option<Duration>,
    health_check_timeout: Option<Duration>,
    /// Spawn mode, old process, from READY until `DONE` (or a rollback): a
    /// clone of the channel a thread reads (the new process's failures, its
    /// forwarded HTTP/3 datagrams); shut down to end that thread.
    watcher: Option<UnixStream>,
    /// Old process: connections are being handed over.
    migrate: Option<Migrate>,
    /// Exec mode: connections collected for the new image.
    exec_conns: Vec<Conn>,
    /// Listeners whose server takes handed-over connections.
    ports: Vec<PortEntry>,
    /// New process: received connections waiting for their server.
    pending_conns: Vec<Conn>,
    /// HTTP/3 connections (see `quic.rs`).
    quic: quic::QuicState,
}

/// A socket being handed over (or kept ready to be).
struct Listener {
    role: Role,
    addr: SocketAddr,
    fd: OwnedFd,
}

/// A live connection being handed over: the socket, the listener it belongs
/// to, and its session state (holding TLS secrets, wiped on drop).
struct Conn {
    role: Role,
    addr: SocketAddr,
    fd: OwnedFd,
    state: SecretBuf,
}

/// An in-progress connection handover (old process).
struct Migrate {
    // Only runtimes that move connections read it.
    #[cfg_attr(not(feature = "rt-threadpool"), allow(dead_code))]
    deadline: Instant,
    target: Target,
    /// Spawn mode: the feature flags of the new process's `HELLO` (in its
    /// READY), telling which connections it can import.
    #[cfg_attr(not(feature = "rt-threadpool"), allow(dead_code))]
    peer_features: u32,
}

enum Target {
    /// Send each connection to the new process over this channel; `None` once
    /// the channel was closed (DONE sent, or a send failed).
    Spawn(Arc<Mutex<Option<UnixStream>>>),
    /// Collect connections into `State::exec_conns`.
    Exec,
}

/// A server listener that takes handed-over connections.
struct PortEntry {
    run: u64,
    role: Role,
    addr: SocketAddr,
    /// Where received connections go; `None` until the runtime attaches.
    sink: Option<Sink>,
}

/// Receives connections handed over from the previous process.
pub(crate) type Sink = Arc<dyn Fn(Adopted) + Send + Sync>;

/// A connection handed over from the previous process: its socket and its
/// session state (`Session::decode_state`), which holds TLS secrets and is
/// wiped on drop.
#[cfg_attr(not(feature = "rt-threadpool"), allow(dead_code))]
pub(crate) struct Adopted {
    pub(crate) stream: TcpStream,
    pub(crate) state: SecretBuf,
}

/// What a runtime should do with an open connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(not(feature = "rt-threadpool"), allow(dead_code))]
pub(crate) enum Migration {
    /// Keep serving it as usual.
    Serve,
    /// Hand it over at its next quiescent point ([`ConnPort::hand_off`]).
    HandOff,
    /// Close it now: an exec handover is past its deadline.
    Close,
}

#[derive(Default, Clone, Copy, PartialEq, Eq, Debug)]
enum Phase {
    /// Normal operation.
    #[default]
    Serving,
    /// `spawn_with` is starting the new process (or stopping one that failed
    /// its probation); servers keep serving.
    Spawning,
    /// The new process is serving and on probation: servers stop accepting
    /// but keep their connections, ready to resume.
    Probation,
    /// `exec_with` is draining the servers and will exec.
    Exec,
    /// The exec failed after the servers had stopped.
    ExecFailed,
    /// A new process has taken over; servers stop.
    HandedOver,
}

impl std::fmt::Debug for Upgrade {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let st = self.lock();
        f.debug_struct("Upgrade")
            .field("upgraded", &st.upgraded)
            .field("phase", &st.phase)
            .field("inherited", &st.inherited.len())
            .field("listeners", &st.listeners.len())
            .finish()
    }
}

impl Upgrade {
    /// A fresh handle with nothing inherited (this process was started normally).
    pub fn new() -> Upgrade {
        Upgrade::default()
    }

    /// Pick up the state handed over by the process this one replaces, if it was
    /// started by [`spawn_with`](Self::spawn_with) / [`exec_with`](Self::exec_with);
    /// otherwise return a fresh handle. Either way the handle can later hand
    /// this process over in turn.
    ///
    /// Call it once, early in `main`, **before starting any other thread**: it
    /// removes the [`ENV`] variable from the environment (so it does not leak
    /// into unrelated child processes), and modifying the environment is only
    /// sound while the process is single-threaded.
    pub fn from_env() -> Result<Upgrade> {
        let Some(value) = sys::take_env(ENV) else {
            return Ok(Upgrade::new());
        };
        let value = value
            .into_string()
            .map_err(|_| bad("malformed upgrade environment variable"))?;
        let (mode, fd) = value
            .split_once(':')
            .ok_or_else(|| bad("malformed upgrade environment variable"))?;
        let fd: RawFd = fd
            .parse()
            .map_err(|_| bad("malformed upgrade environment variable"))?;
        let channel = sys::adopt(fd)?;
        let upgrade = Upgrade::new();
        match mode {
            "sock" => upgrade.receive_from_socket(UnixStream::from(channel))?,
            "file" => upgrade.receive_from_file(File::from(channel))?,
            _ => return Err(bad("unknown upgrade channel kind")),
        }
        Ok(upgrade)
    }

    /// Whether this process was started by a handover.
    pub fn is_upgraded(&self) -> bool {
        self.lock().upgraded
    }

    /// The httpsd version of the process this one replaced, if any.
    pub fn previous_version(&self) -> Option<String> {
        self.lock().prev_version.clone()
    }

    /// Set how long [`spawn_with`](Self::spawn_with) waits for the new process
    /// to report ready before giving up (default [`DEFAULT_READY_TIMEOUT`]).
    pub fn set_ready_timeout(&self, timeout: Duration) {
        self.lock().ready_timeout = Some(timeout);
    }

    /// Set how long open connections are given to reach a point where they
    /// can be handed over to the new process (default
    /// [`DEFAULT_MIGRATION_TIMEOUT`]). Past it, connections still busy are
    /// finished by the old process ([`spawn_with`](Self::spawn_with)) or
    /// closed ([`exec_with`](Self::exec_with), which waits at most this long
    /// for them, plus any request handler still running).
    pub fn set_migration_timeout(&self, timeout: Duration) {
        self.lock().migration_timeout = Some(timeout);
    }

    /// Spawn mode: set how long, counted from the handover, the old process
    /// keeps serving HTTP/3 connections that are still busy at the
    /// [migration timeout](Self::set_migration_timeout) (default
    /// [`DEFAULT_H3_DRAIN_TIMEOUT`]; never less than the migration timeout).
    ///
    /// Such a connection (a long download, a long poll, requests back to
    /// back) stays with the old process — the new one keeps forwarding its
    /// datagrams — and still moves if it becomes idle; it is otherwise
    /// served until it closes or times out. Past this bound the old process
    /// closes those left (their clients reconnect, to the new process) and
    /// its [`run_h3`](crate::Server::run_h3) returns, so a connection that
    /// never rests cannot keep it alive forever.
    pub fn set_h3_drain_timeout(&self, timeout: Duration) {
        self.lock().h3_drain_timeout = Some(timeout);
    }

    /// Spawn mode: set how long the new process is on probation once it
    /// reports ready (default [`DEFAULT_PROBATION`]). Meanwhile this process
    /// accepts no new connection — the new one takes them — but keeps
    /// serving its open connections, and rolls the upgrade back if the new
    /// process fails (see [`spawn_with`](Self::spawn_with)). Zero hands over
    /// right after READY, with no rollback window. Exec mode has no
    /// probation: there is nothing left to roll back to once `exec`
    /// succeeded.
    pub fn set_probation(&self, probation: Duration) {
        self.lock().probation = Some(probation);
    }

    /// Spawn mode: check the new process's health during its
    /// [probation](Self::set_probation): `check` runs every
    /// [interval](Self::set_health_check_interval) and once more at the end
    /// of the probation, each run on a thread of its own. A single `Err` (or
    /// panic), or a run that takes longer than the
    /// [timeout](Self::set_health_check_timeout), fails the new process: the
    /// upgrade is rolled back and `spawn_with` returns an error carrying the
    /// message. Retry inside `check` if one failure should not count. While
    /// a check runs, the new process is still watched (a crash is noticed at
    /// once); a run that times out is abandoned, not interrupted, so give
    /// any I/O it does a timeout of its own too.
    ///
    /// During the probation new connections to the shared listeners reach
    /// the **new** process, so a check that connects to the public address
    /// (e.g. requests a status URL) tests the new binary.
    pub fn set_health_check<F, E>(&self, check: F)
    where
        F: Fn() -> std::result::Result<(), E> + Send + Sync + 'static,
        E: std::fmt::Display,
    {
        let check: HealthCheck = Arc::new(move || check().map_err(|e| e.to_string()));
        self.lock().health_check = Some(check);
    }

    /// Set how often the [health check](Self::set_health_check) runs during
    /// the probation (default [`DEFAULT_HEALTH_CHECK_INTERVAL`]).
    pub fn set_health_check_interval(&self, interval: Duration) {
        self.lock().health_check_interval = Some(interval);
    }

    /// Set how long one run of the [health check](Self::set_health_check)
    /// may take before it counts as failed (default
    /// [`DEFAULT_HEALTH_CHECK_TIMEOUT`]).
    pub fn set_health_check_timeout(&self, timeout: Duration) {
        self.lock().health_check_timeout = Some(timeout);
    }

    /// Spawn mode, new process: tell the old process this one cannot take
    /// over after all — e.g. a startup step that runs once its servers are
    /// up failed — then exit. During the old process's
    /// [probation](Self::set_probation) (or before this process reported
    /// ready) the old process resumes serving, stops this one (`SIGTERM`,
    /// then `SIGKILL`) and its [`spawn_with`](Self::spawn_with) fails with
    /// `reason`. Past the probation the old process is already handing its
    /// connections over and ignores it. No-op in a process not started by
    /// `spawn_with`, or once the old one finished handing over.
    pub fn abort(&self, reason: &str) -> Result<()> {
        let st = self.lock();
        let Some(sock) = &st.prev else {
            return Ok(());
        };
        if st.prev_finished {
            return Ok(());
        }
        let mut end = reason.len().min(MAX_ABORT_REASON);
        while !reason.is_char_boundary(end) {
            end -= 1;
        }
        let frame = wire::encode_frame(kind::ABORT, &[], &reason.as_bytes()[..end]);
        // After READY, HTTP/3 datagrams may be streaming to the old process:
        // queue behind them rather than interleave.
        if st.ready_sent && quic::send_to_prev(&st, &frame) {
            return Ok(());
        }
        sys::send_with_fds(sock, &frame, &[])?;
        Ok(())
    }

    /// Tell the process we replaced that this one is serving, so it stops
    /// accepting. Sent automatically once every inherited socket has been
    /// claimed by a server; call this when the new configuration no longer uses
    /// some of them (they are closed, along with any connection handed over
    /// for them). No-op if not started by a spawn handover or already sent.
    pub fn ready(&self) -> Result<()> {
        let mut st = self.lock();
        st.inherited.clear();
        prune_pending(&mut st);
        drop(st);
        self.send_ready()
    }

    /// Start the new process **alongside** this one and hand it every socket.
    ///
    /// `launch` receives the environment variables the new process needs and
    /// must start it with them, inheriting this process's descriptors (the
    /// default for [`std::process::Command`]).
    ///
    /// Once the new process reports ready, it is on **probation** (see
    /// [`set_probation`](Self::set_probation), default
    /// [`DEFAULT_PROBATION`]): every server attached to this handle stops
    /// accepting new connections (HTTP/3 ones stop reading their UDP socket)
    /// — the new process takes them — but keeps serving its open connections
    /// itself, and keeps its sockets. If the new process fails meanwhile — it
    /// exits, closes the handover channel, gives up
    /// ([`abort`](Self::abort)), or the [health
    /// check](Self::set_health_check) fails — it is stopped (`SIGTERM`, then
    /// `SIGKILL` after a short grace), this process resumes accepting at once
    /// and an error describing the failure is returned: the upgrade was
    /// rolled back. Connections the new process had accepted are lost (their
    /// clients reconnect, to this process); those this process kept serving
    /// are untouched. A later `spawn_with` may try again.
    ///
    /// Past the probation, every server hands its open connections over as
    /// they become idle (every runtime, HTTP/3 included), finishes the
    /// others, and its `run*` call returns `Ok(())` once they are all gone.
    ///
    /// This method blocks through the probation and returns `Ok(())` only
    /// once it passed: the new process took over for good (it does not wait
    /// for the connections). Call it from a thread of its own (an updater's
    /// restart hook, such as rsupd's `on_restart`, runs on the updater's
    /// thread, which is fine).
    ///
    /// If `launch` fails, the new process exits, or it does not report ready
    /// within the [ready timeout](Self::set_ready_timeout), it is killed, an
    /// error is returned, and this process keeps serving as if nothing happened.
    ///
    /// Also fails, without starting anything, while this process is itself
    /// still taking over from a previous spawn handover (the old process has
    /// not finished handing over its connections): retry later.
    pub fn spawn_with<F, E>(&self, launch: F) -> Result<()>
    where
        F: FnOnce(Vec<(String, String)>) -> std::result::Result<Child, E>,
        E: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let (snapshot, timeout, quic_generation) = {
            let mut st = self.lock();
            if st.phase != Phase::Serving {
                return Err(bad("an upgrade is already in progress"));
            }
            if prev_pending(&st) {
                return Err(bad(PREV_PENDING));
            }
            st.phase = Phase::Spawning;
            (
                snapshot(&st),
                st.ready_timeout.unwrap_or(DEFAULT_READY_TIMEOUT),
                quic::own_generation(&st),
            )
        };
        let started = (|| {
            let snapshot = snapshot?;
            let (ours, theirs) = UnixStream::pair()?;
            sys::set_cloexec(theirs.as_raw_fd(), false)?;
            let env = vec![(ENV.to_owned(), format!("sock:{}", theirs.as_raw_fd()))];
            let mut child = launch(env)
                .map_err(|e| Error::Upgrade(format!("starting the new process: {}", e.into())))?;
            drop(theirs);
            match hand_over_and_wait(&ours, &snapshot, quic_generation, &mut child, timeout) {
                Ok(peer) => Ok((ours, peer, child)),
                Err(e) => {
                    // A send failure usually means the new process died; say so.
                    // It closes its descriptors before it is reapable, so give
                    // it a moment to finish exiting.
                    let exited = wait_exit(&mut child, Duration::from_millis(500));
                    let _ = child.kill();
                    let _ = child.wait();
                    Err(match exited {
                        // Platforms differ in how the death surfaces (reset on
                        // send, or end of stream on the ready wait): report it
                        // whichever way it showed up.
                        Some(status) => Error::Upgrade(format!(
                            "the new process exited before taking over ({status}): {e}"
                        )),
                        _ => e,
                    })
                }
            }
        })();
        let (ours, mut peer, mut child) = match started {
            Ok(v) => v,
            Err(e) => {
                self.lock().phase = Phase::Serving;
                self.inner.cond.notify_all();
                return Err(e);
            }
        };
        match self.probation(&ours, &mut peer, &mut child) {
            Ok(()) => {
                self.take_over(ours, &peer, child.id());
                Ok(())
            }
            Err(reason) => Err(self.roll_back(&ours, &mut child, &reason)),
        }
    }

    /// Spawn mode, once the new process is ready: stop accepting (it does
    /// meanwhile), keep serving our connections, and watch it for the
    /// probation period. `Err` with the reason if it failed.
    fn probation(
        &self,
        ours: &UnixStream,
        peer: &mut NewProcess,
        child: &mut Child,
    ) -> std::result::Result<(), String> {
        let (failed_tx, failed) = std::sync::mpsc::channel();
        let (probation, check, interval, check_timeout) = {
            let mut st = self.lock();
            st.phase = Phase::Probation;
            for (_, s) in &st.runs {
                s.set_paused(true);
            }
            // The new process forwards our HTTP/3 datagrams (it reads the
            // shared socket now): our loops stop reading it.
            let inject = quic::begin_probation(&mut st, peer.takes_conns && peer.takes_quic);
            let rest = std::mem::take(&mut peer.rest);
            let watcher = ours.try_clone().and_then(|sock| {
                let ctl = sock.try_clone()?;
                std::thread::Builder::new()
                    .name("httpsd-upgrade-watch".into())
                    .spawn(move || watch_channel(sock, rest, inject, failed_tx))?;
                Ok(ctl)
            });
            match watcher {
                Ok(ctl) => st.watcher = Some(ctl),
                Err(e) => return Err(format!("cannot watch the handover channel: {e}")),
            }
            (
                st.probation.unwrap_or(DEFAULT_PROBATION),
                st.health_check.clone(),
                st.health_check_interval
                    .unwrap_or(DEFAULT_HEALTH_CHECK_INTERVAL)
                    .max(Duration::from_millis(1)),
                st.health_check_timeout
                    .unwrap_or(DEFAULT_HEALTH_CHECK_TIMEOUT),
            )
        };
        eprintln!(
            "httpsd: upgrade: process {} is serving; on probation for {probation:?}",
            child.id()
        );
        // Each run of the health check gets a thread of its own, so a slow or
        // hung check never stops us from noticing the new process failing.
        let start_check = |check: &HealthCheck| {
            let (tx, rx) = std::sync::mpsc::sync_channel(1);
            let check = Arc::clone(check);
            let spawned = std::thread::Builder::new()
                .name("httpsd-upgrade-health".into())
                .spawn(move || {
                    // A panic drops `tx`: reported as such below.
                    let _ = tx.send(check());
                });
            spawned
                .map(|_| (rx, Instant::now()))
                .map_err(|e| format!("cannot run the health check: {e}"))
        };
        let deadline = Instant::now() + probation;
        let mut next_check = Instant::now() + interval;
        let mut running: Option<(
            std::sync::mpsc::Receiver<std::result::Result<(), String>>,
            Instant,
        )> = None;
        // Set once the probation is over and the final check was started.
        let mut final_check = false;
        loop {
            match child.try_wait() {
                Ok(Some(status)) => return Err(format!("the new process exited ({status})")),
                Ok(None) => {}
                Err(e) => return Err(format!("cannot check on the new process: {e}")),
            }
            if let Some((rx, started)) = &running {
                match rx.try_recv() {
                    Ok(Ok(())) => {
                        running = None;
                        if final_check {
                            return Ok(());
                        }
                        next_check = Instant::now() + interval;
                    }
                    Ok(Err(e)) => return Err(format!("the health check failed: {e}")),
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                        return Err("the health check panicked".to_owned());
                    }
                    Err(std::sync::mpsc::TryRecvError::Empty) => {
                        if started.elapsed() >= check_timeout {
                            return Err(format!(
                                "the health check did not answer within {check_timeout:?}"
                            ));
                        }
                    }
                }
            }
            let now = Instant::now();
            if now >= deadline && !final_check {
                // One last check right before committing to the new process
                // (waiting for a run already in progress would not cover the
                // whole probation).
                final_check = true;
                match &check {
                    Some(check) => {
                        if running.is_none() {
                            running = Some(start_check(check)?);
                        } else {
                            // Let the current run finish first, then one more.
                            final_check = false;
                        }
                    }
                    None => return Ok(()),
                }
            }
            if !final_check && self.lock().runs.is_empty() {
                // Every server stopped meanwhile: nothing left to roll back to.
                return Ok(());
            }
            let mut wake = now + READY_POLL;
            if now < deadline {
                wake = wake.min(deadline);
            }
            if let Some(check) = &check
                && !final_check
                && now < deadline
                && running.is_none()
            {
                if now >= next_check {
                    running = Some(start_check(check)?);
                } else {
                    wake = wake.min(next_check);
                }
            }
            if running.is_some() {
                // Poll the running check often enough to react promptly.
                wake = wake.min(now + Duration::from_millis(20));
            }
            match failed.recv_timeout(wake.saturating_duration_since(Instant::now())) {
                Ok(reason) => return Err(reason),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    return Err("stopped watching the handover channel".to_owned());
                }
            }
        }
    }

    /// Spawn mode: the new process failed its probation. Stop it, resume
    /// serving at once, and return the error for `spawn_with`.
    fn roll_back(&self, ours: &UnixStream, child: &mut Child, reason: &str) -> Error {
        let pid = child.id();
        // `try_wait` keeps the status of a reaped child: only signal one that
        // is still ours (its PID cannot have been reused).
        let exited = child.try_wait().ok().flatten();
        if exited.is_none() {
            let _ = sys::terminate(child);
        }
        {
            let mut st = self.lock();
            // Not `Serving` yet: no new upgrade until the old one is gone.
            st.phase = Phase::Spawning;
            for (_, s) in &st.runs {
                s.set_paused(false);
            }
            quic::roll_back(&mut st);
            // Ends the watcher (and any forwarding).
            if let Some(w) = st.watcher.take() {
                let _ = w.shutdown(std::net::Shutdown::Both);
            }
        }
        let _ = ours.shutdown(std::net::Shutdown::Both);
        let status = exited.or_else(|| wait_exit(child, TERM_GRACE)).or_else(|| {
            let _ = child.kill();
            child.wait().ok()
        });
        let status = status.map_or_else(String::new, |s| format!(" ({s})"));
        eprintln!(
            "httpsd: upgrade: rolled back: process {pid} failed its probation: {reason}{status}; \
             serving again"
        );
        let mut st = self.lock();
        st.phase = Phase::Serving;
        self.inner.cond.notify_all();
        Error::Upgrade(format!(
            "the new process ({pid}) failed during its probation, upgrade rolled back: \
             {reason}{status}"
        ))
    }

    /// Spawn mode, past the probation: the new process takes over for good.
    /// Every server stops, handing its connections over as they become idle.
    fn take_over(&self, ours: UnixStream, peer: &NewProcess, pid: u32) {
        let mut st = self.lock();
        let (migration_timeout, h3_drain_timeout) = (
            st.migration_timeout.unwrap_or(DEFAULT_MIGRATION_TIMEOUT),
            st.h3_drain_timeout.unwrap_or(DEFAULT_H3_DRAIN_TIMEOUT),
        );
        eprintln!(
            "httpsd: upgrade: handed over to process {pid}, {}",
            if peer.takes_conns {
                "moving connections"
            } else {
                "draining"
            }
        );
        // Whether the new process forwards our HTTP/3 datagrams (our loops
        // stopped reading for the probation) and takes our HTTP/3
        // connections.
        let forwarded = quic::end_probation(&mut st);
        let channel = if peer.takes_conns {
            // Keep the channel: connections go over it as they become
            // idle, until every server has stopped (or the deadline).
            let now = Instant::now();
            let deadline = now + migration_timeout;
            // Busy HTTP/3 connections are served past the deadline, up to
            // this bound.
            let h3_until = deadline.max(now + h3_drain_timeout);
            let channel = Arc::new(Mutex::new(
                ours.set_write_timeout(Some(CONN_SEND_TIMEOUT))
                    .is_ok()
                    .then_some(ours),
            ));
            st.migrate = Some(Migrate {
                deadline,
                target: Target::Spawn(Arc::clone(&channel)),
                peer_features: peer.features,
            });
            self.inner.migrating.store(true, Ordering::SeqCst);
            Some((channel, deadline, h3_until))
        } else {
            // Best effort: an older new process does not listen for it.
            let _ = send_frame(&ours, kind::DONE, &[], &[]);
            if let Some(w) = st.watcher.take() {
                let _ = w.shutdown(std::net::Shutdown::Both);
            }
            None
        };
        st.phase = Phase::HandedOver;
        for (id, s) in &st.runs {
            // HTTP/3 loops moving their connections stop once done.
            if !forwarded || !quic::is_quic_run(&st, *id) {
                s.trigger();
            }
            // Stopping (or not accepting anyway): the pause is moot.
            s.set_paused(false);
        }
        if let Some((channel, deadline, h3_until)) = channel {
            if forwarded {
                let out = quic::Out::Spawn(Arc::clone(&channel));
                quic::start_handover(self, &mut st, out, deadline, h3_until, true);
            }
            let upgrade = self.clone();
            std::thread::spawn(move || upgrade.finish_spawn(channel, deadline));
        }
        self.inner.cond.notify_all();
    }

    /// Spawn mode, after the new process took over: once every server has
    /// stopped (all connections handed over or finished) or the migration
    /// deadline passed, tell the new process nothing more follows. HTTP/3
    /// loops are always waited for, past the deadline too: their connections
    /// depend on the datagrams forwarded over the channel (they stop by the
    /// [drain timeout](Self::set_h3_drain_timeout) at the latest).
    fn finish_spawn(&self, channel: Arc<Mutex<Option<UnixStream>>>, deadline: Instant) {
        let mut st = self.lock();
        while !st.runs.is_empty() || st.quic.busy > 0 {
            st = match deadline.checked_duration_since(Instant::now()) {
                Some(left) => {
                    self.inner
                        .cond
                        .wait_timeout(st, left)
                        .unwrap_or_else(|e| e.into_inner())
                        .0
                }
                None if st.quic.busy > 0 => {
                    self.inner.cond.wait(st).unwrap_or_else(|e| e.into_inner())
                }
                None => break,
            };
        }
        if matches!(&st.migrate, Some(Migrate { target: Target::Spawn(c), .. }) if Arc::ptr_eq(c, &channel))
        {
            st.migrate = None;
            self.inner.migrating.store(false, Ordering::SeqCst);
        }
        drop(st);
        // Under the channel lock, so no connection is sent after DONE.
        if let Some(sock) = lock_ignoring_poison(&channel).take() {
            let _ = send_frame(&sock, kind::DONE, &[], &[]);
        }
        // Stop reading forwarded datagrams (and watching the new process).
        if let Some(w) = self.lock().watcher.take() {
            let _ = w.shutdown(std::net::Shutdown::Both);
        }
    }

    /// [`spawn_with`](Self::spawn_with) running `program` with this process's
    /// arguments.
    pub fn spawn(&self, program: impl AsRef<std::path::Path>) -> Result<()> {
        let program = program.as_ref().to_owned();
        self.spawn_with(move |env| {
            std::process::Command::new(program)
                .args(std::env::args_os().skip(1))
                .envs(env)
                .spawn()
        })
    }

    /// Replace this process **in place** with the new binary, keeping every
    /// socket and the PID.
    ///
    /// Every server attached to this handle stops accepting (its sockets stay
    /// open: new connections queue in the kernel backlog). Open connections
    /// are collected for the new image as they become idle (every runtime,
    /// HTTP/3 included); those still busy at the [migration
    /// timeout](Self::set_migration_timeout) are closed. Then the handover
    /// state is written to an anonymous file
    /// and `exec` is called: it receives the environment variables the new
    /// process needs and must `exec` the new binary with them (e.g.
    /// `std::os::unix::process::CommandExt::exec`), returning only on failure.
    ///
    /// Only returns on failure. If the failure happens before the servers were
    /// stopped they keep serving; if `exec` itself fails, the servers have
    /// stopped (the collected connections are closed) and their `run*` calls
    /// return the error.
    ///
    /// Like [`spawn_with`](Self::spawn_with), refuses to start while a
    /// previous spawn handover into this process is still finishing.
    pub fn exec_with<F, E>(&self, exec: F) -> Error
    where
        F: FnOnce(Vec<(String, String)>) -> E,
        E: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let (snapshot, quic_generation) = {
            let mut st = self.lock();
            if st.phase != Phase::Serving {
                return bad("an upgrade is already in progress");
            }
            if prev_pending(&st) {
                return bad(PREV_PENDING);
            }
            match snapshot(&st) {
                Ok(s) => {
                    let deadline =
                        Instant::now() + st.migration_timeout.unwrap_or(DEFAULT_MIGRATION_TIMEOUT);
                    st.phase = Phase::Exec;
                    st.migrate = Some(Migrate {
                        deadline,
                        target: Target::Exec,
                        // The new image is unknown until it runs.
                        peer_features: wire::features(),
                    });
                    self.inner.migrating.store(true, Ordering::SeqCst);
                    for (id, s) in &st.runs {
                        // HTTP/3 loops stop once their connections moved.
                        if !quic::is_quic_run(&st, *id) {
                            s.trigger();
                        }
                    }
                    let quic_generation = quic::own_generation(&st);
                    let out = quic::Out::Exec;
                    quic::start_handover(self, &mut st, out, deadline, deadline, false);
                    (s, quic_generation)
                }
                Err(e) => return e,
            }
        };
        // Wait for every server to hand over its connections and stop.
        let (conns, quic_conns) = {
            let mut st = self.lock();
            while !st.runs.is_empty() || st.quic.busy > 0 {
                st = self.inner.cond.wait(st).unwrap_or_else(|e| e.into_inner());
            }
            st.migrate = None;
            self.inner.migrating.store(false, Ordering::SeqCst);
            (
                std::mem::take(&mut st.exec_conns),
                std::mem::take(&mut st.quic.exec_blobs),
            )
        };
        let state = ExecState {
            listeners: &snapshot,
            conns: &conns,
            quic_generation,
            quic_conns: &quic_conns,
        };
        let err = match write_state_file(&state) {
            Ok(file) => {
                let mut inheritable: Vec<RawFd> = snapshot
                    .iter()
                    .map(|l| l.fd.as_raw_fd())
                    .chain(conns.iter().map(|c| c.fd.as_raw_fd()))
                    .collect();
                inheritable.push(file.as_raw_fd());
                match inheritable
                    .iter()
                    .try_for_each(|fd| sys::set_cloexec(*fd, false))
                {
                    Ok(()) => {
                        let env = vec![(ENV.to_owned(), format!("file:{}", file.as_raw_fd()))];
                        let e = exec(env).into();
                        Error::Upgrade(format!("exec of the new process failed: {e}"))
                    }
                    Err(e) => Error::Io(e),
                }
                // `file`, `snapshot` and `conns` drop here, closing the
                // descriptors (and wiping the connections' secrets).
            }
            Err(e) => e,
        };
        drop(conns);
        drop(quic_conns);
        let mut st = self.lock();
        st.phase = Phase::ExecFailed;
        self.inner.cond.notify_all();
        err
    }

    /// [`exec_with`](Self::exec_with) running `program` with this process's
    /// arguments.
    pub fn exec(&self, program: impl AsRef<std::path::Path>) -> Error {
        use std::os::unix::process::CommandExt;
        let program = program.as_ref().to_owned();
        self.exec_with(move |env| {
            std::process::Command::new(program)
                .args(std::env::args_os().skip(1))
                .envs(env)
                .exec()
        })
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        lock_ignoring_poison(&self.inner.state)
    }

    // --- receiving side ------------------------------------------------------

    fn receive_from_socket(&self, sock: UnixStream) -> Result<()> {
        sock.set_read_timeout(Some(RECEIVE_TIMEOUT))?;
        let mut reader = FrameReader::default();
        let mut fds: VecDeque<OwnedFd> = VecDeque::new();
        let mut buf = vec![0u8; 64 * 1024];
        let mut received = Vec::new();
        let mut hello = None;
        let mut quic_generation = None;
        'recv: loop {
            let mut got = Vec::new();
            let n = sys::recv_with_fds(&sock, &mut buf, &mut got)?;
            fds.extend(got);
            if n == 0 {
                return Err(bad("the old process closed the handover channel early"));
            }
            reader.feed(&buf[..n]);
            while let Some(frame) = reader.next_frame()? {
                let frame_fds = take_fds(&mut fds, frame.fds.len())?;
                if hello.is_none() {
                    if frame.kind != kind::HELLO {
                        return Err(bad("handover stream does not start with HELLO"));
                    }
                    hello = Some(wire::parse_hello(&frame.payload)?.version);
                    continue;
                }
                match frame.kind {
                    kind::LISTENER => {
                        if let Some(l) = accept_listener(&frame.payload, frame_fds) {
                            received.push(l);
                        }
                    }
                    kind::QUIC_GENERATION => {
                        quic_generation = wire::parse_quic_generation(&frame.payload).ok();
                    }
                    kind::LISTENERS_END => break 'recv,
                    _ => {} // unknown kind: skip, closing its descriptors
                }
            }
        }
        // Keep the channel for READY and, after it, the connections; it no
        // longer needs a read timeout.
        sock.set_read_timeout(None)?;
        let mut st = self.lock();
        st.upgraded = true;
        st.prev_version = hello;
        st.inherited = received;
        st.prev = Some(sock);
        st.prev_rest = Some((reader, fds));
        if let Some(g) = quic_generation {
            quic::set_prev_generation(&mut st, g, true);
        }
        Ok(())
    }

    fn receive_from_file(&self, mut file: File) -> Result<()> {
        file.rewind()?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        // The state may hold TLS secrets: empty the file (its pages) too.
        let _ = file.set_len(0);
        drop(file);
        let mut reader = FrameReader::default();
        reader.feed(&bytes);
        wire::wipe(&mut bytes);
        let mut seen = HashSet::new();
        let mut received = Vec::new();
        let mut conns = Vec::new();
        let mut quic_conns = Vec::new();
        let mut quic_generation = None;
        let mut hello = None;
        while let Some(frame) = reader.next_frame()? {
            // Adopt this frame's descriptors first so they are closed even if
            // the frame is skipped.
            let mut frame_fds = Vec::with_capacity(frame.fds.len());
            for &fd in &frame.fds {
                if !seen.insert(fd) {
                    return Err(bad("handover state lists a descriptor twice"));
                }
                frame_fds.push(sys::adopt(fd)?);
            }
            if hello.is_none() {
                if frame.kind != kind::HELLO {
                    return Err(bad("handover state does not start with HELLO"));
                }
                hello = Some(wire::parse_hello(&frame.payload)?.version);
                continue;
            }
            match frame.kind {
                kind::LISTENER => {
                    if let Some(l) = accept_listener(&frame.payload, frame_fds) {
                        received.push(l);
                    }
                }
                kind::CONN => {
                    if let Some(c) = accept_conn(&frame.payload, frame_fds) {
                        conns.push(c);
                    }
                }
                kind::QUIC_GENERATION => {
                    quic_generation = wire::parse_quic_generation(&frame.payload).ok();
                }
                kind::QUIC_CONN => {
                    if let Ok(Some((Role::Quic, addr, state))) = wire::parse_conn(&frame.payload) {
                        let mut copy = SecretBuf::with_capacity(state.len());
                        copy.extend_from_slice(state);
                        quic_conns.push(quic::Blob { addr, state: copy });
                    }
                }
                kind::DONE => break,
                _ => {}
            }
        }
        if reader.has_partial() {
            return Err(bad("truncated handover state"));
        }
        let mut st = self.lock();
        st.upgraded = true;
        st.prev_version = hello;
        st.inherited = received;
        // Each waits for the server that claims its listener.
        st.pending_conns = conns;
        st.quic.pending = quic_conns;
        if let Some(g) = quic_generation {
            quic::set_prev_generation(&mut st, g, false);
        }
        prune_pending(&mut st);
        Ok(())
    }

    /// Spawn mode, new process: send READY (once), then start receiving the
    /// connections the old process hands over.
    fn send_ready(&self) -> Result<()> {
        let mut st = self.lock();
        if st.ready_sent {
            return Ok(());
        }
        st.ready_sent = true;
        let Some(sock) = &st.prev else {
            return Ok(());
        };
        // Our HELLO tells the old process we take connections.
        send_frame(sock, kind::READY, &[], &wire::hello())?;
        let receiver = sock.try_clone();
        let sock = sock.try_clone();
        if let Ok(sock) = &sock {
            quic::start_forwarding(&mut st, sock);
        }
        let (reader, fds) = st.prev_rest.take().unwrap_or_default();
        drop(st);
        match receiver {
            Ok(sock) => {
                let upgrade = self.clone();
                std::thread::Builder::new()
                    .name("httpsd-upgrade-recv".into())
                    .spawn(move || upgrade.receive_conns(sock, reader, fds))?;
            }
            Err(e) => {
                self.lock().prev_finished = true;
                eprintln!("httpsd: upgrade: cannot receive connections: {e}");
            }
        }
        Ok(())
    }

    /// Spawn mode, new process: route each connection the old process sends
    /// to its server, until DONE or the channel closes.
    fn receive_conns(&self, sock: UnixStream, mut reader: FrameReader, mut fds: VecDeque<OwnedFd>) {
        let mut buf = vec![0u8; 64 * 1024];
        let result = (|| -> Result<()> {
            loop {
                while let Some(frame) = reader.next_frame()? {
                    let frame_fds = take_fds(&mut fds, frame.fds.len())?;
                    match frame.kind {
                        kind::CONN => {
                            if let Some(c) = accept_conn(&frame.payload, frame_fds) {
                                self.route(c);
                            }
                        }
                        kind::QUIC_CONN => {
                            if let Ok(Some((Role::Quic, addr, state))) =
                                wire::parse_conn(&frame.payload)
                            {
                                quic::route(self, addr, state);
                            }
                        }
                        kind::DONE => return Ok(()),
                        _ => {}
                    }
                }
                let mut got = Vec::new();
                let n = sys::recv_with_fds(&sock, &mut buf, &mut got)?;
                fds.extend(got);
                if n == 0 {
                    return Ok(());
                }
                reader.feed(&buf[..n]);
                // The chunk may hold TLS secrets.
                buf[..n].fill(0);
            }
        })();
        wire::wipe(&mut buf);
        quic::prev_done(self);
        self.lock().prev_finished = true;
        if let Err(e) = result {
            eprintln!("httpsd: upgrade: receiving connections: {e}");
        }
    }

    /// Deliver a received connection to the server listening where it was
    /// accepted, keep it until that server is up, or close it if none will.
    fn route(&self, conn: Conn) {
        let mut st = self.lock();
        let port = st
            .ports
            .iter()
            .find(|p| p.role == conn.role && p.addr == conn.addr);
        let sink = match port {
            Some(p) => p.sink.clone(),
            None if st.inherited.iter().any(|l| conn.matches(l)) => None,
            None => return, // nobody takes it: close
        };
        match sink {
            Some(sink) => {
                drop(st);
                sink(conn.into_adopted());
            }
            None => st.pending_conns.push(conn),
        }
    }

    // --- crate-internal: used by the runtimes --------------------------------

    /// Register a server run: its shutdown handle is triggered when the process
    /// is handed over. Dropping the guard (or [`RunGuard::finish`]) ends it.
    pub(crate) fn begin_run(&self, shutdown: &Shutdown) -> RunGuard {
        let mut st = self.lock();
        let id = st.next_run;
        st.next_run += 1;
        st.runs.push((id, shutdown.clone()));
        match st.phase {
            Phase::Exec | Phase::HandedOver => shutdown.trigger(),
            Phase::Probation => shutdown.set_paused(true),
            _ => {}
        }
        RunGuard {
            upgrade: self.clone(),
            id,
        }
    }

    /// Take the inherited socket for `role` bound to one of `addrs`, if any. A
    /// requested port 0 matches an inherited socket on the same IP.
    fn claim(st: &mut State, role: Role, addrs: &[SocketAddr]) -> Option<OwnedFd> {
        let exact = st.inherited.iter().position(|l| {
            l.role == role
                && addrs
                    .iter()
                    .any(|a| a.ip() == l.addr.ip() && a.port() == l.addr.port())
        });
        let pos = exact.or_else(|| {
            st.inherited.iter().position(|l| {
                l.role == role && addrs.iter().any(|a| a.port() == 0 && a.ip() == l.addr.ip())
            })
        })?;
        Some(st.inherited.remove(pos).fd)
    }

    /// Once every inherited socket has been claimed, tell the old process.
    fn ready_if_all_claimed(&self) {
        let all = {
            let st = self.lock();
            st.inherited.is_empty() && !st.ready_sent
        };
        if all && let Err(e) = self.send_ready() {
            eprintln!("httpsd: upgrade: could not notify the old process: {e}");
        }
    }
}

impl Conn {
    fn matches(&self, l: &Listener) -> bool {
        self.role == l.role && self.addr == l.addr
    }

    fn into_adopted(self) -> Adopted {
        let stream = TcpStream::from(self.fd);
        Adopted {
            stream,
            state: self.state,
        }
    }
}

const PREV_PENDING: &str =
    "the previous upgrade is still finishing (the old process still owns connections); retry later";

/// Whether this process took over from a spawn handover that the old process
/// has not finished yet. Handing this process over meanwhile would strand the
/// old one (its forwarded HTTP/3 datagrams would have nowhere to go).
fn prev_pending(st: &State) -> bool {
    st.ready_sent && st.prev.is_some() && !st.prev_finished
}

/// A server run registered with an [`Upgrade`]. Ends the run on drop.
pub(crate) struct RunGuard {
    upgrade: Upgrade,
    id: u64,
}

impl RunGuard {
    /// Bind (or take over) the TCP listener for `role` on `addrs`. With
    /// `takes_conns`, the runtime also takes the connections handed over for
    /// it (and hands its own over): it gets a [`ConnPort`] for that.
    #[cfg_attr(
        not(any(feature = "rt-threadpool", feature = "rt-tokio", feature = "rt-mio")),
        allow(dead_code)
    )]
    pub(crate) fn tcp_listener(
        &self,
        role: Role,
        addrs: &[SocketAddr],
        takes_conns: bool,
    ) -> Result<(TcpListener, Option<ConnPort>)> {
        let claimed = Upgrade::claim(&mut self.upgrade.lock(), role, addrs);
        let listener = match claimed {
            Some(fd) => TcpListener::from(fd),
            None => TcpListener::bind(addrs)?,
        };
        let addr = listener.local_addr()?;
        self.register(role, addr, listener.as_fd(), takes_conns)?;
        self.upgrade.ready_if_all_claimed();
        let port = takes_conns.then(|| ConnPort {
            upgrade: self.upgrade.clone(),
            run: self.id,
            role,
            addr,
        });
        Ok((listener, port))
    }

    /// Bind (or take over) the UDP socket for `role` on `addrs`.
    #[cfg(feature = "h3")]
    pub(crate) fn udp_socket(&self, role: Role, addrs: &[SocketAddr]) -> Result<UdpSocket> {
        let claimed = Upgrade::claim(&mut self.upgrade.lock(), role, addrs);
        let socket = match claimed {
            Some(fd) => UdpSocket::from(fd),
            None => UdpSocket::bind(addrs)?,
        };
        self.register(role, socket.local_addr()?, socket.as_fd(), false)?;
        self.upgrade.ready_if_all_claimed();
        Ok(socket)
    }

    fn register(
        &self,
        role: Role,
        addr: SocketAddr,
        fd: std::os::fd::BorrowedFd<'_>,
        takes_conns: bool,
    ) -> Result<()> {
        let fd = sys::dup(fd)?;
        let mut st = self.upgrade.lock();
        st.listeners.push((self.id, Listener { role, addr, fd }));
        if takes_conns {
            st.ports.push(PortEntry {
                run: self.id,
                role,
                addr,
                sink: None,
            });
        } else {
            // This server takes no connections: close those received for it.
            prune_pending(&mut st);
        }
        Ok(())
    }

    /// End the run with the runtime's `result`. During an exec handover this
    /// blocks until the `exec` happens (and so never returns) or fails (and
    /// returns the error).
    pub(crate) fn finish(self, result: Result<()>) -> Result<()> {
        let upgrade = self.upgrade.clone();
        drop(self);
        result?;
        let mut st = upgrade.lock();
        while st.phase == Phase::Exec {
            st = upgrade
                .inner
                .cond
                .wait(st)
                .unwrap_or_else(|e| e.into_inner());
        }
        if st.phase == Phase::ExecFailed {
            return Err(bad("the upgrade's exec failed; the server has stopped"));
        }
        Ok(())
    }
}

impl Drop for RunGuard {
    fn drop(&mut self) {
        let mut st = self.upgrade.lock();
        st.runs.retain(|(id, _)| *id != self.id);
        st.listeners.retain(|(id, _)| *id != self.id);
        st.ports.retain(|p| p.run != self.id);
        quic::end_run(&mut st, self.id);
        prune_pending(&mut st);
        self.upgrade.inner.cond.notify_all();
    }
}

/// A TCP listener's link to the connection handover: lets its runtime hand
/// connections over (old process) and receive them (new process). Used by
/// the thread-pool, mio and tokio runtimes (HTTP/3 loops go through
/// `RunGuard::quic_loop` instead).
#[cfg_attr(not(feature = "rt-threadpool"), allow(dead_code))]
pub(crate) struct ConnPort {
    upgrade: Upgrade,
    run: u64,
    role: Role,
    addr: SocketAddr,
}

#[cfg_attr(not(feature = "rt-threadpool"), allow(dead_code))]
impl ConnPort {
    /// What to do with an open connection right now. Cheap while no upgrade
    /// is in progress.
    pub(crate) fn status(&self) -> Migration {
        if !self.upgrade.inner.migrating.load(Ordering::Relaxed) {
            return Migration::Serve;
        }
        let st = self.upgrade.lock();
        match &st.migrate {
            None => Migration::Serve,
            Some(m) if Instant::now() < m.deadline => Migration::HandOff,
            Some(Migrate {
                target: Target::Exec,
                ..
            }) => Migration::Close,
            Some(_) => Migration::Serve,
        }
    }

    /// Hand `stream`, captured at a quiescent point as `state`
    /// (`Session::export_state`), over to the new process. On `true` the new
    /// process owns the connection: drop `stream` (closing only this
    /// process's descriptor) without writing to it again. On `false` nothing
    /// was handed over; keep serving it (an HTTP/2 connection the new process
    /// cannot import stays here for good).
    pub(crate) fn hand_off(&self, stream: &TcpStream, state: &[u8]) -> bool {
        let channel = {
            let mut st = self.upgrade.lock();
            match &st.migrate {
                Some(m) if Instant::now() < m.deadline => match &m.target {
                    // An older (rolled-back) binary would close it.
                    Target::Spawn(_)
                        if is_h2_state(state) && m.peer_features & wire::FEATURE_H2 == 0 =>
                    {
                        return false;
                    }
                    Target::Spawn(channel) => Arc::clone(channel),
                    Target::Exec => {
                        let Ok(fd) = sys::dup(stream.as_fd()) else {
                            return false;
                        };
                        let mut copy = SecretBuf::with_capacity(state.len());
                        copy.extend_from_slice(state);
                        st.exec_conns.push(Conn {
                            role: self.role,
                            addr: self.addr,
                            fd,
                            state: copy,
                        });
                        return true;
                    }
                },
                _ => return false,
            }
        };
        let mut channel = lock_ignoring_poison(&channel);
        let Some(sock) = channel.as_ref() else {
            return false;
        };
        let frame = wire::encode_conn_frame(-1, self.role, self.addr, state);
        match sys::send_with_fds(sock, &frame, &[stream.as_raw_fd()]) {
            Ok(()) => true,
            Err(e) => {
                // The stream may now hold a partial frame: send nothing more.
                eprintln!("httpsd: upgrade: handing a connection over failed: {e}");
                channel.take();
                false
            }
        }
    }

    /// Start taking the connections handed over for this listener: `sink`
    /// receives each (already waiting ones at once). It runs on the thread
    /// receiving them, so it should only queue the connection.
    pub(crate) fn attach(&self, sink: Sink) {
        let waiting = {
            let mut st = self.upgrade.lock();
            let Some(port) = st
                .ports
                .iter_mut()
                .find(|p| p.run == self.run && p.role == self.role)
            else {
                return;
            };
            port.sink = Some(Arc::clone(&sink));
            let (mine, rest): (Vec<Conn>, Vec<Conn>) = std::mem::take(&mut st.pending_conns)
                .into_iter()
                .partition(|c| c.role == self.role && c.addr == self.addr);
            st.pending_conns = rest;
            mine
        };
        for conn in waiting {
            sink(conn.into_adopted());
        }
    }

    /// Stop taking connections (the server is stopping); later ones are closed.
    /// Releases the sink.
    pub(crate) fn detach(&self) {
        let mut st = self.upgrade.lock();
        st.ports
            .retain(|p| !(p.run == self.run && p.role == self.role));
        prune_pending(&mut st);
    }
}

/// Whether an exported session state (`Session::export_state`: format u8 ‖
/// engine u8 ‖ …) is an HTTP/2 connection (engine 2).
fn is_h2_state(state: &[u8]) -> bool {
    state.get(1) == Some(&2)
}

/// Close received connections that no server will take: neither a server
/// with a port nor an unclaimed inherited listener matches them.
fn prune_pending(st: &mut State) {
    let pending = std::mem::take(&mut st.pending_conns);
    st.pending_conns = pending
        .into_iter()
        .filter(|c| {
            st.ports
                .iter()
                .any(|p| p.role == c.role && p.addr == c.addr)
                || st.inherited.iter().any(|l| c.matches(l))
        })
        .collect();
    quic::prune(st);
}

fn lock_ignoring_poison<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Pop the `n` descriptors a frame received over the socket carries.
fn take_fds(fds: &mut VecDeque<OwnedFd>, n: usize) -> Result<Vec<OwnedFd>> {
    (0..n)
        .map(|_| {
            fds.pop_front()
                .ok_or_else(|| bad("handover frame is missing descriptors"))
        })
        .collect()
}

/// Duplicate every registered socket, so the handover holds its own references.
fn snapshot(st: &State) -> Result<Vec<Listener>> {
    st.listeners
        .iter()
        .map(|(_, l)| {
            Ok(Listener {
                role: l.role,
                addr: l.addr,
                fd: sys::dup(l.fd.as_fd())?,
            })
        })
        .collect()
}

/// Turn a received `LISTENER` frame into an inherited socket, or `None` (closing
/// the descriptor) if it is unusable: unknown role, wrong socket type.
fn accept_listener(payload: &[u8], mut fds: Vec<OwnedFd>) -> Option<Listener> {
    let (role, addr) = match wire::parse_listener(payload) {
        Ok(Some(v)) => v,
        _ => return None,
    };
    if fds.len() != 1 {
        return None;
    }
    let fd = fds.pop()?;
    let want = if role.is_stream() {
        libc::SOCK_STREAM
    } else {
        libc::SOCK_DGRAM
    };
    if sys::socket_type(fd.as_fd()).ok()? != want {
        return None;
    }
    // Trust the socket's actual address over the advertised one.
    let actual = if role.is_stream() {
        TcpListener::from(fd.try_clone().ok()?).local_addr()
    } else {
        UdpSocket::from(fd.try_clone().ok()?).local_addr()
    };
    Some(Listener {
        role,
        addr: actual.unwrap_or(addr),
        fd,
    })
}

/// Turn a received `CONN` frame into a connection, or `None` (closing the
/// descriptor) if it is unusable: unknown role, not a stream socket.
fn accept_conn(payload: &[u8], mut fds: Vec<OwnedFd>) -> Option<Conn> {
    let (role, addr, state) = match wire::parse_conn(payload) {
        Ok(Some(v)) => v,
        _ => return None,
    };
    if fds.len() != 1 || !role.is_stream() {
        return None;
    }
    let fd = fds.pop()?;
    if sys::socket_type(fd.as_fd()).ok()? != libc::SOCK_STREAM {
        return None;
    }
    let mut copy = SecretBuf::with_capacity(state.len());
    copy.extend_from_slice(state);
    Some(Conn {
        role,
        addr,
        fd,
        state: copy,
    })
}

fn send_frame(sock: &UnixStream, kind: u8, fds: &[RawFd], payload: &[u8]) -> Result<()> {
    let slots = vec![-1; fds.len()];
    let frame = wire::encode_frame(kind, &slots, payload);
    sys::send_with_fds(sock, &frame, fds)?;
    Ok(())
}

/// Wait up to `grace` for `child` to exit; its status if it did.
fn wait_exit(child: &mut Child, grace: Duration) -> Option<std::process::ExitStatus> {
    let deadline = Instant::now() + grace;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Some(status),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
            _ => return None,
        }
    }
}

/// What the new process announced in its READY.
struct NewProcess {
    /// It takes connections (`CONN` frames).
    takes_conns: bool,
    /// Its `HELLO` feature flags.
    features: u32,
    /// It forwards our HTTP/3 datagrams and takes HTTP/3 connections.
    takes_quic: bool,
    /// What was read past READY (forwarded datagrams may follow at once).
    rest: FrameReader,
}

/// Spawn mode, after the new process started: send it the sockets (and our
/// HTTP/3 generation, if any) and wait for READY.
fn hand_over_and_wait(
    sock: &UnixStream,
    listeners: &[Listener],
    quic_generation: Option<u16>,
    child: &mut Child,
    timeout: Duration,
) -> Result<NewProcess> {
    send_frame(sock, kind::HELLO, &[], &wire::hello())?;
    if let Some(g) = quic_generation {
        send_frame(sock, kind::QUIC_GENERATION, &[], &wire::quic_generation(g))?;
    }
    for l in listeners {
        send_frame(
            sock,
            kind::LISTENER,
            &[l.fd.as_raw_fd()],
            &wire::listener(l.role, l.addr),
        )?;
    }
    send_frame(sock, kind::LISTENERS_END, &[], &[])?;

    sock.set_read_timeout(Some(READY_POLL))?;
    let deadline = Instant::now() + timeout;
    let mut reader = FrameReader::default();
    let mut buf = [0u8; 4096];
    loop {
        let mut fds = Vec::new();
        match sys::recv_with_fds(sock, &mut buf, &mut fds) {
            Ok(0) => return Err(bad("the new process closed the handover channel")),
            Ok(n) => {
                reader.feed(&buf[..n]);
                while let Some(frame) = reader.next_frame()? {
                    if frame.kind == kind::ABORT {
                        return Err(Error::Upgrade(format!(
                            "the new process gave up: {}",
                            abort_reason(&frame.payload)
                        )));
                    }
                    if frame.kind == kind::READY {
                        // An older new process sends an empty READY.
                        let hello = wire::parse_hello(&frame.payload).ok();
                        sock.set_read_timeout(None)?;
                        return Ok(NewProcess {
                            takes_conns: hello
                                .as_ref()
                                .is_some_and(|h| h.proto >= wire::PROTO_CONNS),
                            features: hello.as_ref().map_or(0, |h| h.features),
                            takes_quic: hello.is_some_and(|h| h.features & wire::FEATURE_QUIC != 0),
                            rest: reader,
                        });
                    }
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) => {}
            Err(e) => return Err(e.into()),
        }
        if let Some(status) = child.try_wait()? {
            return Err(Error::Upgrade(format!(
                "the new process exited before taking over ({status})"
            )));
        }
        if Instant::now() >= deadline {
            return Err(bad("the new process did not report ready in time"));
        }
    }
}

/// The reason an `ABORT` frame gives, for messages.
fn abort_reason(payload: &[u8]) -> String {
    let reason = String::from_utf8_lossy(&payload[..payload.len().min(MAX_ABORT_REASON)]);
    if reason.trim().is_empty() {
        "no reason given".to_owned()
    } else {
        reason.into_owned()
    }
}

/// Spawn mode, old process, from READY: read what the new process sends.
/// During the probation, report its failure on `failed` (it gave up, or the
/// channel closed); throughout, inject its forwarded HTTP/3 datagrams. Ends
/// when the channel closes or is shut down (after `DONE`, or a rollback).
fn watch_channel(
    sock: UnixStream,
    mut reader: FrameReader,
    inject: quic::Injector,
    failed: std::sync::mpsc::Sender<String>,
) {
    let mut buf = vec![0u8; 64 * 1024];
    let reason = 'watch: loop {
        loop {
            match reader.next_frame() {
                Ok(Some(frame)) => match frame.kind {
                    kind::QUIC_DGRAM => inject.inject(&frame.payload),
                    kind::ABORT => {
                        let reason = abort_reason(&frame.payload);
                        // Ignored once the probation is over (nobody listens).
                        let _ = failed.send(format!("the new process gave up: {reason}"));
                    }
                    _ => {}
                },
                Ok(None) => break,
                Err(e) => break 'watch format!("the new process sent a malformed frame: {e}"),
            }
        }
        // The new process sends no descriptors: any received are closed.
        let mut fds = Vec::new();
        match sys::recv_with_fds(&sock, &mut buf, &mut fds) {
            Ok(0) => break "the new process closed the handover channel".to_owned(),
            Ok(n) => reader.feed(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => break format!("reading the handover channel: {e}"),
        }
    };
    let _ = failed.send(reason);
}

/// What exec mode hands to the new image.
struct ExecState<'a> {
    listeners: &'a [Listener],
    conns: &'a [Conn],
    quic_generation: Option<u16>,
    quic_conns: &'a [quic::Blob],
}

/// Exec mode: write the handover stream (descriptor numbers inline) to an
/// anonymous file, rewound for the new process to read.
fn write_state_file(state: &ExecState<'_>) -> Result<File> {
    use std::io::Write;
    let mut out = wire::encode_frame(kind::HELLO, &[], &wire::hello());
    if let Some(g) = state.quic_generation {
        wire::put_frame(
            &mut out,
            kind::QUIC_GENERATION,
            &[],
            &wire::quic_generation(g),
        );
    }
    for l in state.listeners {
        out.extend(wire::encode_frame(
            kind::LISTENER,
            &[l.fd.as_raw_fd()],
            &wire::listener(l.role, l.addr),
        ));
    }
    out.extend(wire::encode_frame(kind::LISTENERS_END, &[], &[]));
    let mut file = sys::state_file()?;
    file.write_all(&out)?;
    // Connection frames carry TLS secrets: write each from its own wiped
    // buffer rather than growing one big copy.
    for c in state.conns {
        let frame = wire::encode_conn_frame(c.fd.as_raw_fd(), c.role, c.addr, &c.state);
        file.write_all(&frame)?;
    }
    for c in state.quic_conns {
        file.write_all(&wire::encode_quic_conn_frame(c.addr, &c.state))?;
    }
    file.write_all(&wire::encode_frame(kind::DONE, &[], &[]))?;
    file.rewind()?;
    Ok(file)
}

// Used by the tokio runtime, whose connection tasks wake up for the
// migration deadline instead of polling `status`.
#[cfg(feature = "rt-tokio")]
#[cfg_attr(not(feature = "rt-threadpool"), allow(dead_code))]
impl ConnPort {
    /// When the connection handover in progress (if any) gives up on busy
    /// connections (`status` then turns from `HandOff` to `Close` or `Serve`).
    pub(crate) fn migration_deadline(&self) -> Option<Instant> {
        if !self.upgrade.inner.migrating.load(Ordering::Relaxed) {
            return None;
        }
        self.upgrade.lock().migrate.as_ref().map(|m| m.deadline)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn refuses_to_hand_over_while_the_previous_handover_is_finishing() {
        let u = Upgrade::new();
        {
            let mut st = u.lock();
            st.ready_sent = true;
            st.prev = Some(UnixStream::pair().unwrap().0);
        }
        let mut launched = false;
        let err = u
            .spawn_with(|_| {
                launched = true;
                Err::<Child, _>(std::io::Error::other("not launched"))
            })
            .unwrap_err();
        assert!(!launched);
        assert!(err.to_string().contains("still finishing"), "{err}");
        assert!(
            u.exec_with(|_| std::io::Error::other("not run"))
                .to_string()
                .contains("still finishing")
        );
        // Once the old process is done, a new handover may start.
        u.lock().prev_finished = true;
        let err = u
            .spawn_with(|_| Err::<Child, _>(std::io::Error::other("not launched")))
            .unwrap_err();
        assert!(err.to_string().contains("not launched"), "{err}");
        assert_eq!(u.lock().phase, Phase::Serving);
    }

    /// The probation's watcher reports the new process giving up (with its
    /// reason) and the channel closing.
    #[test]
    fn channel_watcher_reports_abort_and_close() {
        let (ours, theirs) = UnixStream::pair().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let inject = quic::begin_probation(&mut State::default(), false);
        let watcher =
            std::thread::spawn(move || watch_channel(ours, FrameReader::default(), inject, tx));
        // Unknown kinds are skipped; ABORT is reported.
        send_frame(&theirs, 200, &[], b"future").unwrap();
        send_frame(&theirs, kind::ABORT, &[], b"no database").unwrap();
        let got = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(got, "the new process gave up: no database");
        drop(theirs);
        let got = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(got.contains("closed the handover channel"), "{got}");
        watcher.join().unwrap();
        assert_eq!(abort_reason(b""), "no reason given");
    }

    use super::*;
    use std::io::Write;
    use std::os::fd::IntoRawFd;

    /// A connected loopback TCP pair.
    fn tcp_pair() -> (TcpStream, TcpStream) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let a = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (b, _) = l.accept().unwrap();
        (a, b)
    }

    #[test]
    fn exec_state_file_carries_connections() {
        let (mut client, server) = tcp_pair();
        let addr: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let conns = vec![Conn {
            role: Role::Tcp,
            addr,
            fd: OwnedFd::from(server),
            state: {
                let mut s = SecretBuf::default();
                s.extend_from_slice(b"state");
                s
            },
        }];
        let file = write_state_file(&ExecState {
            listeners: &[],
            conns: &conns,
            quic_generation: None,
            quic_conns: &[],
        })
        .unwrap();
        // Hand the descriptor over the way exec would: the receiver adopts
        // the number written in the file, so give up our ownership of it.
        for c in conns {
            let _ = c.fd.into_raw_fd();
        }
        let upgrade = Upgrade::new();
        upgrade.receive_from_file(file).unwrap();
        // No listener claims it and none is inherited: closed at once, so the
        // client sees EOF.
        assert!(upgrade.lock().pending_conns.is_empty());
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut b = [0u8; 1];
        assert_eq!(std::io::Read::read(&mut client, &mut b).unwrap(), 0);
    }

    #[test]
    fn received_connections_wait_for_their_server() {
        let upgrade = Upgrade::new();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        upgrade.lock().inherited.push(Listener {
            role: Role::Tcp,
            addr,
            fd: OwnedFd::from(listener),
        });
        let (mut client, server) = tcp_pair();
        let mut state = SecretBuf::default();
        state.extend_from_slice(b"xyz");
        upgrade.route(Conn {
            role: Role::Tcp,
            addr,
            fd: OwnedFd::from(server),
            state,
        });
        assert_eq!(upgrade.lock().pending_conns.len(), 1);

        // The server claims the listener, then attaches: the waiting
        // connection is delivered, socket and state intact.
        let run = upgrade.begin_run(&Shutdown::new());
        let (_l, port) = run.tcp_listener(Role::Tcp, &[addr], true).unwrap();
        let port = port.unwrap();
        let got = Arc::new(Mutex::new(Vec::new()));
        let sink_got = Arc::clone(&got);
        port.attach(Arc::new(move |a: Adopted| {
            sink_got.lock().unwrap().push(a);
        }));
        let mut got = got.lock().unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(&got[0].state[..], b"xyz");
        got[0].stream.write_all(b"hi").unwrap();
        let mut b = [0u8; 2];
        std::io::Read::read_exact(&mut client, &mut b).unwrap();
        assert_eq!(&b, b"hi");
    }

    #[test]
    fn exec_hand_off_collects_until_the_deadline() {
        let upgrade = Upgrade::new();
        let run = upgrade.begin_run(&Shutdown::new());
        let (_l, port) = run
            .tcp_listener(Role::Tcp, &["127.0.0.1:0".parse().unwrap()], true)
            .unwrap();
        let port = port.unwrap();
        let (_client, server) = tcp_pair();
        assert_eq!(port.status(), Migration::Serve);
        assert!(!port.hand_off(&server, b"s"));

        {
            let mut st = upgrade.lock();
            st.migrate = Some(Migrate {
                deadline: Instant::now() + Duration::from_secs(60),
                target: Target::Exec,
                peer_features: 0,
            });
            upgrade.inner.migrating.store(true, Ordering::SeqCst);
        }
        assert_eq!(port.status(), Migration::HandOff);
        assert!(port.hand_off(&server, b"s"));
        assert_eq!(upgrade.lock().exec_conns.len(), 1);

        upgrade.lock().migrate.as_mut().unwrap().deadline = Instant::now();
        assert_eq!(port.status(), Migration::Close);
        assert!(!port.hand_off(&server, b"s"));
    }

    /// Spawn mode: an HTTP/2 connection only goes to a new process that
    /// announced it imports HTTP/2; HTTP/1 ones go regardless.
    #[test]
    fn spawn_hand_off_checks_the_new_process_takes_http2() {
        let upgrade = Upgrade::new();
        let run = upgrade.begin_run(&Shutdown::new());
        let (_l, port) = run
            .tcp_listener(Role::Tcp, &["127.0.0.1:0".parse().unwrap()], true)
            .unwrap();
        let port = port.unwrap();
        let (_client, server) = tcp_pair();
        let (ours, _theirs) = UnixStream::pair().unwrap();
        upgrade.lock().migrate = Some(Migrate {
            deadline: Instant::now() + Duration::from_secs(60),
            target: Target::Spawn(Arc::new(Mutex::new(Some(ours)))),
            peer_features: 0, // e.g. a rollback to an older binary
        });
        upgrade.inner.migrating.store(true, Ordering::SeqCst);
        let h1 = b"\x01\x01\x00state";
        let h2 = b"\x01\x02\x01state";
        assert!(!port.hand_off(&server, h2), "kept: it could not import it");
        assert!(port.hand_off(&server, h1));
        upgrade.lock().migrate.as_mut().unwrap().peer_features = wire::FEATURE_H2;
        assert!(port.hand_off(&server, h2));
    }
}
