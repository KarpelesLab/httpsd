//! Asynchronous runtime driver, built on tokio.
//!
//! Each accepted connection becomes a tokio task. The sans-I/O [`Session`] does
//! all protocol work synchronously inside the task; tokio only provides the
//! async socket reads and writes. This reuses the exact same engine, TLS, and
//! compression code paths as the blocking runtimes.
//!
//! Seamless upgrades: with a handover port, a shutdown triggered by the upgrade
//! wakes the accept loop and every connection task at once; each task hands
//! its connection over at its next quiescent point (an idle one right away).
//! Connections handed over by the previous process become tasks of their own,
//! carrying on as established sessions.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};

use crate::error::Result;
use crate::rt::LoopPort as Port;
use crate::rt::common::{self, IO_TIMEOUT, MIN_PROGRESS, READ_BUF};
use crate::rt::shutdown::Shutdown;
use crate::session::{Session, SessionConfig};

#[cfg(feature = "tls")]
use crate::tls::ReloadableAcceptor;

/// A connection handed over by the previous process (never any without
/// handover support).
#[cfg(all(unix, feature = "upgrade"))]
type Adopted = crate::upgrade::Adopted;
#[cfg(not(all(unix, feature = "upgrade")))]
type Adopted = ();

/// Global ceiling on connections served concurrently. Every accept spawns an
/// unbounded task otherwise, so a connection flood can exhaust memory and file
/// descriptors. The cap is a generous safety ceiling (well clear of normal
/// concurrency); excess connections are shed by dropping them immediately so the
/// kernel backlog absorbs and ultimately rejects the burst.
const MAX_INFLIGHT: usize = 8192;

struct Shared {
    cfg: SessionConfig,
    #[cfg(feature = "tls")]
    tls: Option<ReloadableAcceptor>,
    /// Number of connections currently being served (gated by [`MAX_INFLIGHT`]).
    inflight: AtomicUsize,
    /// Becomes `true` when the server's shutdown is triggered (by the user or
    /// an upgrade taking over).
    triggered: watch::Receiver<bool>,
    /// Seamless-upgrade connection handover for the listener, if any.
    #[cfg(all(unix, feature = "upgrade"))]
    port: Option<Port>,
}

/// Bind and serve on a tokio runtime until a fatal listener error (or a
/// shutdown). With a handover `port`, also serve connections handed over by
/// the previous process, and hand ours over when this one is replaced.
pub(crate) async fn run(
    listener: std::net::TcpListener,
    cfg: SessionConfig,
    limiter: Arc<common::PeerLimiter>,
    #[cfg(feature = "tls")] tls: Option<ReloadableAcceptor>,
    shutdown: Shutdown,
    port: Option<Port>,
) -> Result<()> {
    listener.set_nonblocking(true)?;
    let listener = TcpListener::from_std(listener)?;

    // Wake the accept loop and the connection tasks the moment shutdown is
    // triggered, rather than at their next poll or read timeout.
    let (trigger_tx, triggered) = watch::channel(false);
    let trigger_tx = Arc::new(trigger_tx);
    let _shutdown_hook = {
        let tx = Arc::clone(&trigger_tx);
        shutdown.on_trigger(move || {
            tx.send_replace(true);
        })
    };
    if shutdown.is_triggered() {
        trigger_tx.send_replace(true);
    }
    // Accepting pauses while an upgrade's new process is on probation (it
    // accepts meanwhile), and resumes if that upgrade is rolled back.
    // The state is re-read under the channel's lock, so the hook and the
    // initial sync below cannot leave a stale value behind.
    let (pause_tx, mut paused) = watch::channel(false);
    let pause_tx = Arc::new(pause_tx);
    let sync_pause = {
        let shutdown = shutdown.clone();
        move |tx: &watch::Sender<bool>| {
            tx.send_if_modified(|p| {
                let now = shutdown.is_paused();
                std::mem::replace(p, now) != now
            });
        }
    };
    let sync_pause = Arc::new(sync_pause);
    let _pause_hook = {
        let (tx, sync) = (Arc::clone(&pause_tx), Arc::clone(&sync_pause));
        shutdown.on_pause(move |_| sync(&tx))
    };
    sync_pause(&pause_tx);

    #[cfg(not(all(unix, feature = "upgrade")))]
    let _ = port;
    let shared = Arc::new(Shared {
        cfg,
        #[cfg(feature = "tls")]
        tls,
        inflight: AtomicUsize::new(0),
        triggered: triggered.clone(),
        #[cfg(all(unix, feature = "upgrade"))]
        port,
    });

    // Connections handed over by the previous process arrive on its thread;
    // the accept loop turns each into a task.
    #[cfg_attr(not(all(unix, feature = "upgrade")), allow(unused_variables))]
    let (adopt_tx, mut adopt_rx) = mpsc::unbounded_channel::<Adopted>();
    #[cfg(all(unix, feature = "upgrade"))]
    if let Some(port) = &shared.port {
        port.attach(Arc::new(move |adopted| {
            let _ = adopt_tx.send(adopted);
        }));
    }

    let mut triggered = triggered;
    loop {
        if shutdown.is_triggered() {
            break;
        }
        if *paused.borrow_and_update() {
            // Keep taking handed-over connections; accept again once resumed.
            tokio::select! {
                Some(adopted) = adopt_rx.recv() => spawn_adopted(adopted, &shared, &limiter),
                _ = triggered.wait_for(|t| *t) => {}
                _ = paused.changed() => {}
            }
            continue;
        }
        // Bound the accept so the loop periodically re-checks the shutdown flag
        // even if the wakeup were missed.
        tokio::select! {
            accepted = tokio::time::timeout(common::SHUTDOWN_POLL, listener.accept()) => {
                match accepted {
                    Ok(Ok((stream, peer))) => {
                        // Shed load past the global cap by dropping the connection.
                        if shared.inflight.fetch_add(1, Ordering::Relaxed) >= MAX_INFLIGHT {
                            shared.inflight.fetch_sub(1, Ordering::Relaxed);
                            drop(stream);
                            continue;
                        }
                        // Enforce the per-IP cap. On rejection, release the inflight
                        // slot we just claimed and drop the connection.
                        let guard = match limiter.admit(Some(peer.ip())) {
                            Some(g) => g,
                            None => {
                                shared.inflight.fetch_sub(1, Ordering::Relaxed);
                                drop(stream);
                                continue;
                            }
                        };
                        let shared = Arc::clone(&shared);
                        tokio::spawn(async move {
                            // Hold the per-IP slot for the whole connection.
                            let _guard = guard;
                            let outcome = serve(stream, &shared).await;
                            shared.inflight.fetch_sub(1, Ordering::Relaxed);
                            if cfg!(debug_assertions)
                                && let Err(e) = outcome
                            {
                                eprintln!("httpsd: connection ended: {e}");
                            }
                        });
                    }
                    Ok(Err(e)) => {
                        if common::note_accept_error("accept error", &e) {
                            tokio::time::sleep(common::ACCEPT_BACKOFF).await;
                        }
                    }
                    // Poll tick: no connection within the window, re-check shutdown.
                    Err(_elapsed) => {}
                }
            }
            Some(adopted) = adopt_rx.recv() => spawn_adopted(adopted, &shared, &limiter),
            _ = triggered.wait_for(|t| *t) => {}
            // A pause cancels the pending accept at once: during an upgrade's
            // probation the new process takes every new connection.
            _ = paused.changed() => {}
        }
    }

    // No more handed-over connections (later ones are closed); take in those
    // already queued: they are handed on, or served, like ours.
    #[cfg(all(unix, feature = "upgrade"))]
    if let Some(port) = &shared.port {
        port.detach();
    }
    while let Ok(adopted) = adopt_rx.try_recv() {
        spawn_adopted(adopted, &shared, &limiter);
    }

    // Drain: wait for in-flight tasks to finish (or move to the new process),
    // bounded by the grace period.
    let deadline = Instant::now() + common::SHUTDOWN_GRACE;
    while shared.inflight.load(Ordering::Relaxed) > 0 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Ok(())
}

/// Serve a connection handed over by the previous process in a task of its own.
#[cfg(all(unix, feature = "upgrade"))]
fn spawn_adopted(adopted: Adopted, shared: &Arc<Shared>, limiter: &Arc<common::PeerLimiter>) {
    // Already admitted by the previous process: counted, never shed.
    let guard = limiter.admit_always(adopted.stream.peer_addr().ok().map(|a| a.ip()));
    shared.inflight.fetch_add(1, Ordering::Relaxed);
    let shared = Arc::clone(shared);
    tokio::spawn(async move {
        let _guard = guard;
        let outcome = serve_adopted(adopted, &shared).await;
        shared.inflight.fetch_sub(1, Ordering::Relaxed);
        if cfg!(debug_assertions)
            && let Err(e) = outcome
        {
            eprintln!("httpsd: handed-over connection ended: {e}");
        }
    });
}

#[cfg(not(all(unix, feature = "upgrade")))]
fn spawn_adopted((): Adopted, _: &Arc<Shared>, _: &Arc<common::PeerLimiter>) {}

async fn serve(stream: TcpStream, shared: &Shared) -> Result<()> {
    stream.set_nodelay(true).ok();
    let session = build_session(shared)?;
    drive(stream, session, shared, false).await
}

/// Rebuild a handed-over connection's session (under this server's TLS mode,
/// which must match) and carry on where the previous process stopped.
#[cfg(all(unix, feature = "upgrade"))]
async fn serve_adopted(adopted: Adopted, shared: &Shared) -> Result<()> {
    use crate::error::Error;
    let session = {
        let state = Session::decode_state(&adopted.state)?;
        let cfg = shared.cfg.clone();
        #[cfg(feature = "tls")]
        let session = match (&shared.tls, state.tls) {
            (None, None) => Some(Session::import_plain(cfg, state.engine)),
            (Some(acceptor), Some(tls)) => {
                let tls = acceptor.current().import(tls)?;
                Some(Session::import_tls(cfg, tls, state.engine))
            }
            _ => None,
        };
        #[cfg(not(feature = "tls"))]
        let session = state
            .tls
            .is_none()
            .then(|| Session::import_plain(cfg, state.engine));
        session.ok_or_else(|| {
            Error::Upgrade("a handed-over connection does not match this server's TLS mode".into())
        })?
    };
    let std_stream = adopted.stream;
    std_stream.set_nonblocking(true)?;
    let stream = TcpStream::from_std(std_stream)?;
    stream.set_nodelay(true).ok();
    drive(stream, session, shared, true).await
}

/// What an upgrade in progress wants done with a connection right now: `None`
/// to keep serving it, `Some(true)` once it was handed over (drop it without
/// writing again), `Some(false)` to close it (an exec handover past its
/// deadline).
#[cfg(all(unix, feature = "upgrade"))]
fn handover(shared: &Shared, stream: &TcpStream, session: &Session) -> Option<bool> {
    use crate::upgrade::Migration;
    use std::os::fd::AsFd;
    let port = shared.port.as_ref()?;
    match port.status() {
        Migration::Serve => None,
        Migration::Close => Some(false),
        Migration::HandOff => {
            let state = session.export_state()?;
            // The handover takes a std socket; lend it a duplicate descriptor.
            let fd = stream.as_fd().try_clone_to_owned().ok()?;
            port.hand_off(&std::net::TcpStream::from(fd), &state)
                .then_some(true)
        }
    }
}

/// Resolves when a connection should look at the handover again: when the
/// shutdown is triggered, then at the migration deadline (if any).
#[cfg(all(unix, feature = "upgrade"))]
async fn handover_wake(triggered: &mut watch::Receiver<bool>, shared: &Shared) {
    if !*triggered.borrow() {
        if triggered.wait_for(|t| *t).await.is_err() {
            std::future::pending::<()>().await;
        }
        return;
    }
    match shared.port.as_ref().and_then(Port::migration_deadline) {
        Some(deadline) if deadline > Instant::now() => {
            tokio::time::sleep_until(deadline.into()).await;
        }
        _ => std::future::pending().await,
    }
}

#[cfg(all(unix, feature = "upgrade"))]
fn has_port(shared: &Shared) -> bool {
    shared.port.is_some()
}

#[cfg(not(all(unix, feature = "upgrade")))]
async fn handover_wake(_: &mut watch::Receiver<bool>, _: &Shared) {
    std::future::pending().await
}

#[cfg(not(all(unix, feature = "upgrade")))]
fn has_port(_: &Shared) -> bool {
    false
}

/// Write everything the session has to send. Drains fully before the next
/// read: a file body is streamed in bounded chunks across successive
/// `to_send` calls, and a GET client sends nothing more, so a single flush
/// would stall mid-body.
async fn flush(stream: &mut TcpStream, session: &mut Session) -> Result<()> {
    loop {
        let out = session.to_send()?;
        if out.is_empty() {
            break;
        }
        stream.write_all(&out).await?;
        stream.flush().await?;
        if !session.has_output() {
            break;
        }
    }
    Ok(())
}

/// Drive one connection to completion (or until it moves to a new process).
/// `resumed`: the session was handed over by the previous process.
async fn drive(
    mut stream: TcpStream,
    mut session: Session,
    shared: &Shared,
    resumed: bool,
) -> Result<()> {
    session.set_addrs(stream.peer_addr().ok(), stream.local_addr().ok());
    // Stream bodies are produced on other threads; their producer wakes this
    // task through the session's waker.
    let wake = Arc::new(tokio::sync::Notify::new());
    {
        let wake = Arc::clone(&wake);
        session.set_waker(move || wake.notify_one());
    }
    #[cfg(all(unix, feature = "upgrade"))]
    if resumed {
        // Serve whatever complete request it carried along.
        session.resume();
        flush(&mut stream, &mut session).await?;
    }
    #[cfg(not(all(unix, feature = "upgrade")))]
    let _ = resumed;
    let mut triggered = shared.triggered.clone();
    let watch_handover = has_port(shared);

    let mut buf = vec![0u8; READ_BUF];
    // Minimum-throughput deadline (the async analogue of the blocking runtime's
    // rule, see `common::MIN_PROGRESS`): every read is bounded by the time left
    // in the current window, and the window only resets once the peer delivers
    // `MIN_PROGRESS` bytes. A read that elapses without meeting the floor — a
    // fully idle peer or a slow-trickle slowloris — closes the connection. This
    // covers the TLS handshake, the request head, and bodies uniformly. While a
    // response body is streaming the peer is legitimately quiet, so the window
    // is held open.
    let mut window_deadline = Instant::now() + IO_TIMEOUT;
    let mut window_bytes: usize = 0;
    loop {
        // Everything queued has been written: if an upgrade is under way and
        // the session is idle, this is where the connection moves.
        #[cfg(all(unix, feature = "upgrade"))]
        match handover(shared, &stream, &session) {
            None => {}
            Some(true) => return Ok(()),
            Some(false) => break,
        }
        let streaming = session.is_streaming();
        if streaming {
            window_deadline = Instant::now() + IO_TIMEOUT;
            window_bytes = 0;
        }
        let remaining = window_deadline.saturating_duration_since(Instant::now());
        tokio::select! {
            read = tokio::time::timeout(remaining, stream.read(&mut buf)) => {
                let n = match read {
                    Ok(r) => r?,
                    // Window expired without the peer meeting the throughput
                    // floor (it is reset to zero the instant the floor is met
                    // below): idle or trickle.
                    // While streaming, a quiet peer is fine: keep going.
                    Err(_elapsed) if streaming => continue,
                    Err(_elapsed) => break,
                };
                if n == 0 {
                    // Peer closed. Mid-stream, dropping the session is what
                    // tells the producer (`BodySender::is_closed`).
                    break;
                }
                window_bytes = window_bytes.saturating_add(n);
                if window_bytes >= MIN_PROGRESS {
                    window_deadline = Instant::now() + IO_TIMEOUT;
                    window_bytes = 0;
                }
                // Don't charge the session's processing time (the handler runs
                // synchronously inside `received`) against the peer's window.
                let started = Instant::now();
                session.received(&buf[..n])?;
                window_deadline += started.elapsed();
            }
            _ = wake.notified(), if streaming => {}
            // An upgrade started (or its deadline passed): re-check above.
            _ = handover_wake(&mut triggered, shared), if watch_handover => {}
        }
        flush(&mut stream, &mut session).await?;
        if session.wants_close() {
            break;
        }
    }
    Ok(())
}

fn build_session(shared: &Shared) -> Result<Session> {
    #[cfg(feature = "tls")]
    if let Some(acceptor) = &shared.tls {
        let acc = acceptor.current();
        return Ok(Session::tls(shared.cfg.clone(), acc.accept()?));
    }
    Ok(Session::plain(shared.cfg.clone()))
}
