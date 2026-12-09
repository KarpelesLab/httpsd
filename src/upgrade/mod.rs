//! Seamless binary upgrades: hand a running server's sockets to a new process.
//!
//! An [`Upgrade`] handle is shared by every [`Server`](crate::Server) in a
//! process. When it is time to switch to a new binary (typically after an
//! auto-updater installed one), the old process hands the new one its listening
//! sockets over an IPC channel. The new process starts serving on the very same
//! sockets, so no connection attempt is ever refused, and the old process stops
//! accepting only once the new one is up.
//!
//! Two ways to start the new process:
//!
//! * [`spawn_with`](Upgrade::spawn_with) — **alongside**. The new process gets a
//!   Unix socket to the old one; the descriptors travel over it. Once the new
//!   process reports it is serving, the old one stops accepting, finishes its
//!   in-flight work and its `run*` calls return. If the new process fails to
//!   start or never reports ready, the old one simply carries on serving: a bad
//!   binary never takes the service down. The PID changes.
//! * [`exec_with`](Upgrade::exec_with) — **in place**. The old process stops
//!   accepting (the sockets stay open, so new connections wait in the kernel
//!   backlog), finishes its in-flight work, writes the handover state to an
//!   anonymous file and `exec`s the new binary, which inherits the descriptors.
//!   The PID is kept (friendly to service managers that track it); there is no
//!   fallback once `exec` succeeded.
//!
//! On the receiving side the new process calls [`Upgrade::from_env`] early in
//! `main` and attaches the handle to its servers with
//! [`Server::upgrade`](crate::Server::upgrade). Each server then picks up the
//! inherited socket matching its role and address instead of binding a fresh
//! one; once every inherited socket has been claimed the old process is told
//! the new one is ready.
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
//! skipped. The descriptors travel as `SCM_RIGHTS` over the socket (spawn mode)
//! or are inherited across `exec` (exec mode); the location of the channel is
//! passed to the new process in the [`ENV`] environment variable.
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

mod sys;
mod wire;

use std::collections::{HashSet, VecDeque};
use std::fs::File;
use std::io::{Read, Seek};
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::os::fd::{AsFd, AsRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::process::Child;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use crate::error::{Error, Result};
use crate::rt::Shutdown;

pub(crate) use wire::Role;
use wire::{FrameReader, bad, kind};

/// The environment variable that tells a new process where its handover state
/// is: `sock:<fd>` (spawn mode) or `file:<fd>` (exec mode). Consumed (and
/// removed) by [`Upgrade::from_env`].
pub const ENV: &str = "HTTPSD_UPGRADE";

/// How long [`Upgrade::spawn_with`] waits for the new process to report ready,
/// unless changed with [`Upgrade::set_ready_timeout`].
pub const DEFAULT_READY_TIMEOUT: Duration = Duration::from_secs(60);

/// How long the new process waits for the old one to send its sockets.
const RECEIVE_TIMEOUT: Duration = Duration::from_secs(30);
/// Poll interval while waiting for the new process (to notice it exiting).
const READY_POLL: Duration = Duration::from_millis(100);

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
    ready_sent: bool,
    /// Sockets of this process's running servers, by run id.
    listeners: Vec<(u64, Listener)>,
    /// Running servers and their shutdown handles.
    runs: Vec<(u64, Shutdown)>,
    next_run: u64,
    phase: Phase,
    ready_timeout: Option<Duration>,
}

/// A socket being handed over (or kept ready to be).
struct Listener {
    role: Role,
    addr: SocketAddr,
    fd: OwnedFd,
}

#[derive(Default, Clone, Copy, PartialEq, Eq, Debug)]
enum Phase {
    /// Normal operation.
    #[default]
    Serving,
    /// `spawn_with` is starting the new process; servers keep serving.
    Spawning,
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

    /// Tell the process we replaced that this one is serving, so it stops
    /// accepting. Sent automatically once every inherited socket has been
    /// claimed by a server; call this when the new configuration no longer uses
    /// some of them (they are closed). No-op if not started by a spawn handover
    /// or already sent.
    pub fn ready(&self) -> Result<()> {
        let mut st = self.lock();
        st.inherited.clear();
        send_ready(&mut st)
    }

    /// Start the new process **alongside** this one and hand it every socket.
    ///
    /// `launch` receives the environment variables the new process needs and
    /// must start it with them, inheriting this process's descriptors (the
    /// default for [`std::process::Command`]). Once the new process reports ready,
    /// every server attached to this handle stops accepting, finishes its
    /// in-flight connections, and its `run*` call returns `Ok(())`; this method
    /// returns as soon as the handover is done (it does not wait for the drain).
    ///
    /// If `launch` fails, the new process exits, or it does not report ready
    /// within the [ready timeout](Self::set_ready_timeout), it is killed, an
    /// error is returned, and this process keeps serving as if nothing happened.
    pub fn spawn_with<F, E>(&self, launch: F) -> Result<()>
    where
        F: FnOnce(Vec<(String, String)>) -> std::result::Result<Child, E>,
        E: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let (snapshot, timeout) = {
            let mut st = self.lock();
            if st.phase != Phase::Serving {
                return Err(bad("an upgrade is already in progress"));
            }
            st.phase = Phase::Spawning;
            (
                snapshot(&st),
                st.ready_timeout.unwrap_or(DEFAULT_READY_TIMEOUT),
            )
        };
        let result = (|| {
            let snapshot = snapshot?;
            let (ours, theirs) = UnixStream::pair()?;
            sys::set_cloexec(theirs.as_raw_fd(), false)?;
            let env = vec![(ENV.to_owned(), format!("sock:{}", theirs.as_raw_fd()))];
            let mut child = launch(env)
                .map_err(|e| Error::Upgrade(format!("starting the new process: {}", e.into())))?;
            drop(theirs);
            match hand_over_and_wait(&ours, &snapshot, &mut child, timeout) {
                Ok(()) => {
                    // Best effort: the new process may not listen for it.
                    let _ = send_frame(&ours, kind::DONE, &[], &[]);
                    eprintln!(
                        "httpsd: upgrade: handed over to process {}, draining",
                        child.id()
                    );
                    Ok(())
                }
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
        let mut st = self.lock();
        match result {
            Ok(()) => {
                st.phase = Phase::HandedOver;
                for (_, s) in &st.runs {
                    s.trigger();
                }
            }
            Err(_) => st.phase = Phase::Serving,
        }
        self.inner.cond.notify_all();
        result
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
    /// open: new connections queue in the kernel backlog) and finishes its
    /// in-flight connections. Then the handover state is written to an
    /// anonymous file and `exec` is called: it receives the environment
    /// variables the new process needs and must `exec` the new binary with them
    /// (e.g. `std::os::unix::process::CommandExt::exec`), returning only on
    /// failure.
    ///
    /// Only returns on failure. If the failure happens before the servers were
    /// stopped they keep serving; if `exec` itself fails, the servers have
    /// stopped and their `run*` calls return the error.
    pub fn exec_with<F, E>(&self, exec: F) -> Error
    where
        F: FnOnce(Vec<(String, String)>) -> E,
        E: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let snapshot = {
            let mut st = self.lock();
            if st.phase != Phase::Serving {
                return bad("an upgrade is already in progress");
            }
            match snapshot(&st) {
                Ok(s) => {
                    st.phase = Phase::Exec;
                    for (_, s) in &st.runs {
                        s.trigger();
                    }
                    s
                }
                Err(e) => return e,
            }
        };
        // Wait for every server to drain and stop.
        {
            let mut st = self.lock();
            while !st.runs.is_empty() {
                st = self.inner.cond.wait(st).unwrap_or_else(|e| e.into_inner());
            }
        }
        let err = match write_state_file(&snapshot) {
            Ok(file) => {
                let mut inheritable: Vec<RawFd> =
                    snapshot.iter().map(|l| l.fd.as_raw_fd()).collect();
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
                // `file` and `snapshot` drop here, closing the descriptors.
            }
            Err(e) => e,
        };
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
        self.inner.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    // --- receiving side ------------------------------------------------------

    fn receive_from_socket(&self, sock: UnixStream) -> Result<()> {
        sock.set_read_timeout(Some(RECEIVE_TIMEOUT))?;
        let mut reader = FrameReader::default();
        let mut fds: VecDeque<OwnedFd> = VecDeque::new();
        let mut buf = vec![0u8; 64 * 1024];
        let mut received = Vec::new();
        let mut hello = None;
        'recv: loop {
            let mut got = Vec::new();
            let n = sys::recv_with_fds(&sock, &mut buf, &mut got)?;
            fds.extend(got);
            if n == 0 {
                return Err(bad("the old process closed the handover channel early"));
            }
            reader.feed(&buf[..n]);
            while let Some(frame) = reader.next_frame()? {
                let mut frame_fds = Vec::with_capacity(frame.fds.len());
                for _ in 0..frame.fds.len() {
                    frame_fds.push(
                        fds.pop_front()
                            .ok_or_else(|| bad("handover frame is missing descriptors"))?,
                    );
                }
                if hello.is_none() {
                    if frame.kind != kind::HELLO {
                        return Err(bad("handover stream does not start with HELLO"));
                    }
                    hello = Some(wire::parse_hello(&frame.payload)?.1);
                    continue;
                }
                match frame.kind {
                    kind::LISTENER => {
                        if let Some(l) = accept_listener(&frame.payload, frame_fds) {
                            received.push(l);
                        }
                    }
                    kind::LISTENERS_END => break 'recv,
                    _ => {} // unknown kind: skip, closing its descriptors
                }
            }
        }
        // Keep the channel for READY; it no longer needs a read timeout.
        sock.set_read_timeout(None)?;
        let mut st = self.lock();
        st.upgraded = true;
        st.prev_version = hello;
        st.inherited = received;
        st.prev = Some(sock);
        Ok(())
    }

    fn receive_from_file(&self, mut file: File) -> Result<()> {
        file.rewind()?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        drop(file);
        let mut reader = FrameReader::default();
        reader.feed(&bytes);
        let mut seen = HashSet::new();
        let mut received = Vec::new();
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
                hello = Some(wire::parse_hello(&frame.payload)?.1);
                continue;
            }
            match frame.kind {
                kind::LISTENER => {
                    if let Some(l) = accept_listener(&frame.payload, frame_fds) {
                        received.push(l);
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
        Ok(())
    }

    // --- crate-internal: used by the runtimes --------------------------------

    /// Register a server run: its shutdown handle is triggered when the process
    /// is handed over. Dropping the guard (or [`RunGuard::finish`]) ends it.
    pub(crate) fn begin_run(&self, shutdown: &Shutdown) -> RunGuard {
        let mut st = self.lock();
        let id = st.next_run;
        st.next_run += 1;
        st.runs.push((id, shutdown.clone()));
        if matches!(st.phase, Phase::Exec | Phase::HandedOver) {
            shutdown.trigger();
        }
        RunGuard {
            upgrade: self.clone(),
            id,
        }
    }

    /// Take the inherited socket for `role` bound to one of `addrs`, if any. A
    /// requested port 0 matches an inherited socket on the same IP.
    fn claim(&self, role: Role, addrs: &[SocketAddr]) -> Option<OwnedFd> {
        let mut st = self.lock();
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
        let fd = st.inherited.remove(pos).fd;
        if st.inherited.is_empty()
            && let Err(e) = send_ready(&mut st)
        {
            eprintln!("httpsd: upgrade: could not notify the old process: {e}");
        }
        Some(fd)
    }
}

/// A server run registered with an [`Upgrade`]. Ends the run on drop.
pub(crate) struct RunGuard {
    upgrade: Upgrade,
    id: u64,
}

impl RunGuard {
    /// Bind (or take over) the TCP listener for `role` on `addrs`.
    pub(crate) fn tcp_listener(&self, role: Role, addrs: &[SocketAddr]) -> Result<TcpListener> {
        let listener = match self.upgrade.claim(role, addrs) {
            Some(fd) => TcpListener::from(fd),
            None => TcpListener::bind(addrs)?,
        };
        self.register(role, listener.local_addr()?, listener.as_fd())?;
        Ok(listener)
    }

    /// Bind (or take over) the UDP socket for `role` on `addrs`.
    #[cfg(feature = "h3")]
    pub(crate) fn udp_socket(&self, role: Role, addrs: &[SocketAddr]) -> Result<UdpSocket> {
        let socket = match self.upgrade.claim(role, addrs) {
            Some(fd) => UdpSocket::from(fd),
            None => UdpSocket::bind(addrs)?,
        };
        self.register(role, socket.local_addr()?, socket.as_fd())?;
        Ok(socket)
    }

    fn register(
        &self,
        role: Role,
        addr: SocketAddr,
        fd: std::os::fd::BorrowedFd<'_>,
    ) -> Result<()> {
        let fd = sys::dup(fd)?;
        self.upgrade
            .lock()
            .listeners
            .push((self.id, Listener { role, addr, fd }));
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
        self.upgrade.inner.cond.notify_all();
    }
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

fn send_ready(st: &mut State) -> Result<()> {
    if st.ready_sent {
        return Ok(());
    }
    st.ready_sent = true;
    if let Some(sock) = &st.prev {
        send_frame(sock, kind::READY, &[], &[])?;
    }
    Ok(())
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

/// Spawn mode, after the new process started: send it the sockets and wait for
/// READY.
fn hand_over_and_wait(
    sock: &UnixStream,
    listeners: &[Listener],
    child: &mut Child,
    timeout: Duration,
) -> Result<()> {
    send_frame(sock, kind::HELLO, &[], &wire::hello())?;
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
                    if frame.kind == kind::READY {
                        return Ok(());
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

/// Exec mode: write the handover stream (descriptor numbers inline) to an
/// anonymous file, rewound for the new process to read.
fn write_state_file(listeners: &[Listener]) -> Result<File> {
    use std::io::Write;
    let mut out = wire::encode_frame(kind::HELLO, &[], &wire::hello());
    for l in listeners {
        out.extend(wire::encode_frame(
            kind::LISTENER,
            &[l.fd.as_raw_fd()],
            &wire::listener(l.role, l.addr),
        ));
    }
    out.extend(wire::encode_frame(kind::LISTENERS_END, &[], &[]));
    out.extend(wire::encode_frame(kind::DONE, &[], &[]));
    let mut file = sys::state_file()?;
    file.write_all(&out)?;
    file.rewind()?;
    Ok(file)
}
