//! Single-thread readiness event-loop driver, built on mio.
//!
//! One `mio::Poll` multiplexes the listener and every connection on a single
//! thread with non-blocking sockets. Each connection keeps a sans-I/O
//! [`Session`] plus a small outbound buffer for bytes that couldn't be written
//! immediately; the loop tracks `WRITABLE` interest only while that buffer is
//! non-empty. The protocol/TLS/compression logic is identical to the other
//! runtimes.
//!
//! Seamless upgrades: with a handover port, a shutdown triggered by the upgrade
//! wakes the loop at once; it stops accepting and hands every connection over
//! at its next quiescent point (checked after each event while draining).
//! Connections handed over by the previous process arrive through the same
//! [`Waker`] and join the loop as established sessions.

use std::collections::HashMap;
use std::io::{ErrorKind, Read, Write};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use mio::net::{TcpListener, TcpStream};
use mio::{Events, Interest, Poll, Token, Waker};

use crate::error::{Error, Result};
use crate::rt::LoopPort as Port;
use crate::rt::common::{self, IO_TIMEOUT, MIN_PROGRESS, READ_BUF};
use crate::rt::shutdown::Shutdown;
use crate::session::{Session, SessionConfig};

#[cfg(feature = "tls")]
use crate::tls::ReloadableAcceptor;

const LISTENER: Token = Token(0);
/// Token of the [`Waker`] stream-body producers (and the shutdown / handover
/// hooks) use to wake the loop.
const WAKER: Token = Token(usize::MAX);

/// Wakes the event loop for connections whose stream body has new data.
struct Wakeups {
    waker: Waker,
    /// Connections to service on the next [`WAKER`] event.
    pending: Mutex<Vec<Token>>,
    /// Connections handed over by the previous process, to adopt.
    #[cfg(all(unix, feature = "upgrade"))]
    adopted: Mutex<Vec<crate::upgrade::Adopted>>,
}

impl Wakeups {
    fn wake(&self, token: Token) {
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(token);
        let _ = self.waker.wake();
    }

    fn take(&self) -> Vec<Token> {
        std::mem::take(&mut *self.pending.lock().unwrap_or_else(|e| e.into_inner()))
    }

    #[cfg(all(unix, feature = "upgrade"))]
    fn adopt(&self, adopted: crate::upgrade::Adopted) {
        self.adopted
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(adopted);
        let _ = self.waker.wake();
    }

    #[cfg(all(unix, feature = "upgrade"))]
    fn take_adopted(&self) -> Vec<crate::upgrade::Adopted> {
        std::mem::take(&mut *self.adopted.lock().unwrap_or_else(|e| e.into_inner()))
    }
}

/// Ceiling on simultaneously tracked connections. The connection map would grow
/// unbounded otherwise, letting a flood exhaust memory and file descriptors.
/// Accepts past the cap are shed (accepted then dropped so the kernel backlog
/// keeps draining).
const MAX_CONNS: usize = 8192;

/// How often the idle sweep runs. The single-thread loop has no per-connection
/// timer, so instead of a full timer wheel we wake `poll` at this cadence and
/// evict connections that have gone idle (a coarse but cheap simplification; the
/// worst-case extra lifetime of an idle/trickling peer is one interval past its
/// deadline).
const SWEEP_INTERVAL: Duration = Duration::from_secs(1);

struct Conn {
    stream: TcpStream,
    session: Session,
    out: Vec<u8>,
    out_pos: usize,
    read_closed: bool,
    /// Instant of the last window in which the peer met the [`MIN_PROGRESS`]
    /// throughput floor. A connection whose `progress_since` falls more than
    /// [`IO_TIMEOUT`] behind now is idle or slow-trickling and is evicted.
    progress_since: Instant,
    /// Bytes received in the current window (reset once it reaches the floor).
    progress_bytes: usize,
    /// Holds this connection's per-IP slot; releases it when the `Conn` is
    /// dropped (idle sweep, done, or error).
    _peer_guard: common::PeerGuard,
}

impl Conn {
    fn new(stream: TcpStream, session: Session, guard: common::PeerGuard) -> Conn {
        Conn {
            stream,
            session,
            out: Vec::new(),
            out_pos: 0,
            read_closed: false,
            progress_since: Instant::now(),
            progress_bytes: 0,
            _peer_guard: guard,
        }
    }

    /// Record `n` freshly read bytes, advancing the progress window when the
    /// throughput floor is met. Returns nothing; eviction is decided by the
    /// periodic sweep against [`Self::progress_since`].
    fn note_progress(&mut self, n: usize, now: Instant) {
        self.progress_bytes = self.progress_bytes.saturating_add(n);
        if self.progress_bytes >= MIN_PROGRESS {
            self.progress_since = now;
            self.progress_bytes = 0;
        }
    }

    /// Whether the connection has failed the minimum-throughput rule: no full
    /// `MIN_PROGRESS` window completed within [`IO_TIMEOUT`].
    fn is_idle(&self, now: Instant) -> bool {
        now.duration_since(self.progress_since) > IO_TIMEOUT
    }
}

impl Conn {
    fn pending_out(&self) -> bool {
        self.out_pos < self.out.len()
    }

    fn interest(&self) -> Interest {
        if self.pending_out() {
            Interest::READABLE | Interest::WRITABLE
        } else {
            Interest::READABLE
        }
    }

    /// Queue freshly produced response bytes.
    fn enqueue(&mut self, bytes: Vec<u8>) {
        if bytes.is_empty() {
            return;
        }
        if self.pending_out() {
            self.out.extend_from_slice(&bytes);
        } else {
            self.out = bytes;
            self.out_pos = 0;
        }
    }

    /// Write as much of the outbound buffer as the socket will take.
    fn flush_out(&mut self) -> std::io::Result<()> {
        while self.pending_out() {
            match self.stream.write(&self.out[self.out_pos..]) {
                Ok(0) => break,
                Ok(n) => self.out_pos += n,
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        if !self.pending_out() {
            self.out.clear();
            self.out_pos = 0;
        }
        Ok(())
    }

    /// Whether the connection is finished and can be dropped.
    fn is_done(&self) -> bool {
        !self.pending_out() && (self.session.wants_close() || self.read_closed)
    }

    /// Hand the connection over to the new process if it is at a quiescent
    /// point: nothing left to write, the session idle between requests. On
    /// `true` the new process owns it: drop it without writing again.
    #[cfg(all(unix, feature = "upgrade"))]
    fn hand_off(&self, port: &Port) -> bool {
        use std::os::fd::AsFd;
        if self.pending_out() || self.read_closed {
            return false;
        }
        let Some(state) = self.session.export_state() else {
            return false;
        };
        // The handover takes a std socket; lend it a duplicate descriptor.
        let Ok(fd) = self.stream.as_fd().try_clone_to_owned() else {
            return false;
        };
        port.hand_off(&std::net::TcpStream::from(fd), &state)
    }
}

/// Bind and serve on a single-thread mio event loop until a fatal error (or a
/// shutdown). With a handover `port`, the loop also serves connections handed
/// over by the previous process, and hands its own over when this one is
/// replaced.
pub(crate) fn run(
    listener: std::net::TcpListener,
    cfg: SessionConfig,
    limiter: Arc<common::PeerLimiter>,
    #[cfg(feature = "tls")] tls: Option<ReloadableAcceptor>,
    shutdown: Shutdown,
    port: Option<Port>,
) -> Result<()> {
    listener.set_nonblocking(true)?;
    let mut listener = TcpListener::from_std(listener);
    let mut poll = Poll::new()?;
    poll.registry()
        .register(&mut listener, LISTENER, Interest::READABLE)?;

    let wakeups = Arc::new(Wakeups {
        waker: Waker::new(poll.registry(), WAKER)?,
        pending: Mutex::new(Vec::new()),
        #[cfg(all(unix, feature = "upgrade"))]
        adopted: Mutex::new(Vec::new()),
    });
    // React to a shutdown (or an upgrade taking over) at once rather than at
    // the next sweep: the loop re-checks the flag on every wakeup.
    let _shutdown_hook = {
        let wakeups = Arc::clone(&wakeups);
        shutdown.on_trigger(move || {
            let _ = wakeups.waker.wake();
        })
    };
    // Likewise when an upgrade on probation pauses or resumes accepting.
    let _pause_hook = {
        let wakeups = Arc::clone(&wakeups);
        shutdown.on_pause(move |_| {
            let _ = wakeups.waker.wake();
        })
    };
    // Connections handed over by the previous process arrive on its thread:
    // queue them and wake the loop to adopt them.
    #[cfg(all(unix, feature = "upgrade"))]
    if let Some(port) = &port {
        let wakeups = Arc::clone(&wakeups);
        port.attach(Arc::new(move |adopted| wakeups.adopt(adopted)));
    }
    #[cfg(not(all(unix, feature = "upgrade")))]
    let _ = port;
    let mut events = Events::with_capacity(1024);
    let mut conns: HashMap<Token, Conn> = HashMap::new();
    let mut next_token = 1usize;
    let mut next_sweep = Instant::now() + SWEEP_INTERVAL;
    // Once shutdown is requested we stop accepting and drain existing
    // connections until the map empties or this deadline passes.
    let mut drain_deadline: Option<Instant> = None;
    // When descriptor exhaustion (EMFILE/ENFILE) makes `accept()` fail, the
    // listener stays readable, so retrying immediately spins the CPU. Rather
    // than `thread::sleep` (which in this single-threaded loop would also freeze
    // every existing connection's I/O and the idle sweep), we record a
    // "backoff-until" instant and simply skip processing listener readiness
    // until it passes — existing connections keep being serviced meanwhile.
    let mut accept_backoff_until: Option<Instant> = None;
    // Accepting is paused while an upgrade's new process is on probation
    // (it accepts meanwhile). Readiness is edge-triggered, so on resuming
    // the loop accepts whatever queued up in between at once.
    let mut paused = false;

    loop {
        // Enter drain mode the first time shutdown is observed: stop accepting,
        // set a grace deadline, and return once no connections remain.
        if shutdown.is_triggered() && drain_deadline.is_none() {
            drain_deadline = Some(Instant::now() + common::SHUTDOWN_GRACE);
            // No more handed-over connections: later ones are closed.
            #[cfg(all(unix, feature = "upgrade"))]
            if let Some(port) = &port {
                port.detach();
                // Some may have been queued just before.
                adopt_queued(
                    &poll,
                    &cfg,
                    &limiter,
                    #[cfg(feature = "tls")]
                    &tls,
                    &wakeups,
                    &mut conns,
                    &mut next_token,
                );
                migrate(&poll, &mut conns, port);
            }
        }
        if let Some(deadline) = drain_deadline
            && (conns.is_empty() || Instant::now() >= deadline)
        {
            return Ok(());
        }

        // Wake at least once per sweep interval so idle peers are reaped even
        // when no socket is otherwise readable/writable. When an accept backoff
        // is pending, clamp the timeout so the loop also wakes to resume
        // accepting the moment fd pressure is expected to have cleared.
        let now = Instant::now();
        let mut deadline = next_sweep;
        if let Some(until) = accept_backoff_until
            && until < deadline
        {
            deadline = until;
        }
        // While draining, clamp the poll timeout so the loop exits promptly once
        // the connection map empties, rather than waiting a full sweep interval.
        if drain_deadline.is_some() {
            let drain_wake = now + Duration::from_millis(100);
            if drain_wake < deadline {
                deadline = drain_wake;
            }
        }
        let timeout = deadline.saturating_duration_since(now);

        // A transient EINTR must not take down the whole server; retry the poll.
        // Genuinely fatal errors still propagate.
        if let Err(e) = poll.poll(&mut events, Some(timeout)) {
            if e.kind() == ErrorKind::Interrupted {
                continue;
            }
            return Err(Error::Io(e));
        }

        // Is the accept backoff still in force this iteration?
        let now = Instant::now();
        let backing_off = matches!(accept_backoff_until, Some(until) if now < until);
        if !backing_off {
            accept_backoff_until = None;
        }
        // While draining we must not accept new connections; leave the listener
        // readiness undrained (readable) just like the backoff case does.
        let draining = drain_deadline.is_some();
        if shutdown.is_paused() {
            paused = true;
        } else if paused && !backing_off {
            paused = false;
            // Resumed: take the connections that queued up while paused.
            if !draining
                && let Some(backoff) = accept_ready(
                    &listener,
                    &poll,
                    &cfg,
                    &limiter,
                    #[cfg(feature = "tls")]
                    &tls,
                    &wakeups,
                    &mut conns,
                    &mut next_token,
                )
            {
                accept_backoff_until = Some(backoff);
            }
        }

        for event in events.iter() {
            match event.token() {
                // Skip the listener while backing off, draining or paused:
                // leave it readable so the next poll (clamped to wake near
                // `accept_backoff_until`, or promptly while draining) will
                // re-deliver the readiness once we are ready to accept again.
                LISTENER if backing_off || draining || paused => {}
                LISTENER => {
                    if let Some(backoff) = accept_ready(
                        &listener,
                        &poll,
                        &cfg,
                        &limiter,
                        #[cfg(feature = "tls")]
                        &tls,
                        &wakeups,
                        &mut conns,
                        &mut next_token,
                    ) {
                        accept_backoff_until = Some(backoff);
                    }
                }
                WAKER => {
                    for token in wakeups.take() {
                        handle_conn(token, false, &poll, &mut conns);
                    }
                    #[cfg(all(unix, feature = "upgrade"))]
                    adopt_queued(
                        &poll,
                        &cfg,
                        &limiter,
                        #[cfg(feature = "tls")]
                        &tls,
                        &wakeups,
                        &mut conns,
                        &mut next_token,
                    );
                }
                token => handle_conn(token, event.is_readable(), &poll, &mut conns),
            }
        }

        // While draining for an upgrade, hand over every connection that has
        // reached a quiescent point (or close them all once an exec handover
        // runs out of time). Busy ones are retried after their next event;
        // the drain clamp above wakes the loop for the deadline.
        #[cfg(all(unix, feature = "upgrade"))]
        if draining && let Some(port) = &port {
            migrate(&poll, &mut conns, port);
        }

        let now = Instant::now();
        if now >= next_sweep {
            sweep_idle(&poll, &mut conns, now);
            next_sweep = now + SWEEP_INTERVAL;
        }
    }
}

/// Upgrade in progress: hand over the connections that can go now, or close
/// them all when an exec handover's deadline has passed.
#[cfg(all(unix, feature = "upgrade"))]
fn migrate(poll: &Poll, conns: &mut HashMap<Token, Conn>, port: &Port) {
    use crate::upgrade::Migration;
    let gone: Vec<Token> = match port.status() {
        Migration::Serve => return,
        Migration::Close => conns.keys().copied().collect(),
        Migration::HandOff => conns
            .iter()
            .filter(|(_, c)| c.hand_off(port))
            .map(|(t, _)| *t)
            .collect(),
    };
    for token in gone {
        if let Some(mut conn) = conns.remove(&token) {
            // Deregister while our descriptor is still open: the socket lives
            // on in the new process, and its epoll entry would outlive ours.
            let _ = poll.registry().deregister(&mut conn.stream);
        }
    }
}

/// Adopt the connections handed over by the previous process that are
/// waiting: rebuild each session and let it carry on in this loop.
#[allow(clippy::too_many_arguments)]
#[cfg(all(unix, feature = "upgrade"))]
fn adopt_queued(
    poll: &Poll,
    cfg: &SessionConfig,
    limiter: &Arc<common::PeerLimiter>,
    #[cfg(feature = "tls")] tls: &Option<ReloadableAcceptor>,
    wakeups: &Arc<Wakeups>,
    conns: &mut HashMap<Token, Conn>,
    next_token: &mut usize,
) {
    for adopted in wakeups.take_adopted() {
        let std_stream = adopted.stream;
        // Already admitted by the previous process: counted, never shed.
        let guard = limiter.admit_always(std_stream.peer_addr().ok().map(|a| a.ip()));
        if std_stream.set_nonblocking(true).is_err() {
            continue;
        }
        let mut session = match import_session(
            cfg,
            #[cfg(feature = "tls")]
            tls,
            &adopted.state,
        ) {
            Ok(s) => s,
            Err(e) => {
                if cfg!(debug_assertions) {
                    eprintln!("httpsd: handed-over connection refused: {e}");
                }
                continue;
            }
        };
        let mut stream = TcpStream::from_std(std_stream);
        stream.set_nodelay(true).ok();
        let token = Token(*next_token);
        *next_token += 1;
        session.set_addrs(stream.peer_addr().ok(), stream.local_addr().ok());
        {
            let wakeups = Arc::clone(wakeups);
            session.set_waker(move || wakeups.wake(token));
        }
        // Serve whatever complete request it carried along.
        session.resume();
        if poll
            .registry()
            .register(&mut stream, token, Interest::READABLE)
            .is_err()
        {
            continue;
        }
        conns.insert(token, Conn::new(stream, session, guard));
        // Flush the resumed output and read anything already waiting.
        handle_conn(token, true, poll, conns);
    }
}

/// Rebuild the session of a connection handed over by the previous process,
/// under this server's TLS mode (which must match the connection's).
#[cfg(all(unix, feature = "upgrade"))]
fn import_session(
    cfg: &SessionConfig,
    #[cfg(feature = "tls")] tls: &Option<ReloadableAcceptor>,
    state: &[u8],
) -> Result<Session> {
    let state = Session::decode_state(state)?;
    #[cfg(feature = "tls")]
    match (tls, state.tls) {
        (None, None) => return Ok(Session::import_plain(cfg.clone(), state.engine)),
        (Some(acceptor), Some(tls)) => {
            let tls = acceptor.current().import(tls)?;
            return Ok(Session::import_tls(cfg.clone(), tls, state.engine));
        }
        _ => {}
    }
    #[cfg(not(feature = "tls"))]
    if state.tls.is_none() {
        return Ok(Session::import_plain(cfg.clone(), state.engine));
    }
    Err(Error::Upgrade(
        "a handed-over connection does not match this server's TLS mode".into(),
    ))
}

/// Evict connections that have failed the minimum-throughput rule (idle or
/// slow-trickle), deregistering and dropping them to free the descriptor.
fn sweep_idle(poll: &Poll, conns: &mut HashMap<Token, Conn>, now: Instant) {
    // A connection streaming a response body is legitimately quiet on input.
    for conn in conns.values_mut() {
        if conn.session.is_streaming() {
            conn.progress_since = now;
            conn.progress_bytes = 0;
        }
    }
    let stale: Vec<Token> = conns
        .iter()
        .filter(|(_, c)| c.is_idle(now))
        .map(|(t, _)| *t)
        .collect();
    for token in stale {
        if let Some(mut conn) = conns.remove(&token) {
            let _ = poll.registry().deregister(&mut conn.stream);
        }
    }
}

/// Drain the listener backlog. Returns `Some(instant)` when a descriptor
/// exhaustion error asks the caller to back off accepting until that instant
/// (see [`note_accept_error`]); the caller must skip the listener until then
/// rather than sleeping the whole single-thread loop.
#[allow(clippy::too_many_arguments)]
fn accept_ready(
    listener: &TcpListener,
    poll: &Poll,
    cfg: &SessionConfig,
    limiter: &Arc<common::PeerLimiter>,
    #[cfg(feature = "tls")] tls: &Option<ReloadableAcceptor>,
    wakeups: &Arc<Wakeups>,
    conns: &mut HashMap<Token, Conn>,
    next_token: &mut usize,
) -> Option<Instant> {
    loop {
        match listener.accept() {
            Ok((mut stream, _addr)) => {
                stream.set_nodelay(true).ok();
                // Shed past the cap: drop the freshly accepted socket but keep
                // draining the backlog so the listener does not stay hot.
                if conns.len() >= MAX_CONNS {
                    drop(stream);
                    continue;
                }
                // Enforce the per-IP cap; dropping `stream` closes the connection.
                let guard = match limiter.admit(stream.peer_addr().ok().map(|a| a.ip())) {
                    Some(g) => g,
                    None => {
                        drop(stream);
                        continue;
                    }
                };
                let mut session = match build_session(
                    cfg,
                    #[cfg(feature = "tls")]
                    tls,
                ) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("httpsd: session init failed: {e}");
                        continue;
                    }
                };
                let token = Token(*next_token);
                *next_token += 1;
                session.set_addrs(stream.peer_addr().ok(), stream.local_addr().ok());
                {
                    let wakeups = Arc::clone(wakeups);
                    session.set_waker(move || wakeups.wake(token));
                }
                if poll
                    .registry()
                    .register(&mut stream, token, Interest::READABLE)
                    .is_err()
                {
                    continue;
                }
                conns.insert(token, Conn::new(stream, session, guard));
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => break,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => {
                // On descriptor exhaustion, ask the caller to back off (skip the
                // listener) instead of sleeping the whole loop.
                if crate::rt::common::note_accept_error("accept error", &e) {
                    return Some(Instant::now() + crate::rt::common::ACCEPT_BACKOFF);
                }
                break;
            }
        }
    }
    None
}

fn handle_conn(token: Token, readable: bool, poll: &Poll, conns: &mut HashMap<Token, Conn>) {
    let Some(conn) = conns.get_mut(&token) else {
        return;
    };

    let result = drive(conn, readable);

    let finished = result.is_err() || conn.is_done();
    if finished {
        if let Some(mut conn) = conns.remove(&token) {
            let _ = poll.registry().deregister(&mut conn.stream);
        }
        return;
    }

    // Update readiness interest to reflect any newly buffered output.
    let interest = conn.interest();
    let _ = poll
        .registry()
        .reregister(&mut conn.stream, token, interest);
}

/// Process one readiness event (or a stream-body wakeup) for a connection.
fn drive(conn: &mut Conn, readable: bool) -> Result<()> {
    if readable && !conn.read_closed {
        let mut buf = [0u8; READ_BUF];
        loop {
            match conn.stream.read(&mut buf) {
                Ok(0) => {
                    conn.read_closed = true;
                    break;
                }
                Ok(n) => {
                    let started = Instant::now();
                    conn.note_progress(n, started);
                    conn.session.received(&buf[..n])?;
                    // The handler runs synchronously inside `received`; that
                    // time is ours, not the peer's, so it must not count toward
                    // the idle sweep (a slow handler would otherwise get its
                    // connection evicted before the response is written).
                    conn.progress_since += started.elapsed();
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(Error::Io(e)),
            }
        }
        // Queue whatever the engine produced now (handshake records or the first
        // response chunk); `pump_writes` then streams any remaining body.
        let out = conn.session.to_send()?;
        conn.enqueue(out);
    }

    // Drain the outbound buffer and, as the socket accepts more, pull the next
    // body chunk — so a file body is streamed without buffering it whole and
    // without stalling when the socket back-pressures.
    pump_writes(conn)?;
    Ok(())
}

/// Flush the outbound buffer, pulling successive body chunks from the session as
/// the socket drains. Stops when the socket back-pressures (the buffer is left
/// non-empty, so `WRITABLE` interest is re-armed) or the session has no more
/// output. Memory stays bounded: at most one chunk is buffered at a time.
fn pump_writes(conn: &mut Conn) -> Result<()> {
    loop {
        conn.flush_out()?;
        if conn.pending_out() {
            break; // socket full; wait for the next WRITABLE event
        }
        // A streaming body (notably on HTTP/2, where new DATA is framed only
        // inside `to_send`) may have output even when none is queued yet.
        if !conn.session.has_output() && !conn.session.is_streaming() {
            break;
        }
        let out = conn.session.to_send()?;
        if out.is_empty() {
            break;
        }
        conn.enqueue(out);
    }
    Ok(())
}

fn build_session(
    cfg: &SessionConfig,
    #[cfg(feature = "tls")] tls: &Option<ReloadableAcceptor>,
) -> Result<Session> {
    #[cfg(feature = "tls")]
    if let Some(acceptor) = tls {
        let acc = acceptor.current();
        return Ok(Session::tls(cfg.clone(), acc.accept()?));
    }
    Ok(Session::plain(cfg.clone()))
}
