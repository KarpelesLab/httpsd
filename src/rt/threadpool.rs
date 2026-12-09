//! Blocking runtime backed by a fixed pool of worker threads.
//!
//! The accept loop runs on the calling thread and hands each accepted socket to
//! a bounded set of worker threads over a channel. With one worker the server
//! is effectively single-threaded; with N workers up to N connections are
//! served concurrently. There is no async runtime involved.

use std::io::ErrorKind;
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, Sender, SyncSender};
use std::sync::{Arc, Mutex};
use std::thread;

use crate::error::Result;
use crate::rt::TlsMode;
use crate::rt::common::{self, Port, serve_blocking};
use crate::rt::redirect::{self, HttpCtx};
use crate::rt::shutdown::Shutdown;
use crate::session::{Session, SessionConfig};

#[cfg(feature = "acme")]
use crate::{acme::CertChoice, rt::route};

/// Shared, immutable per-server context handed to each worker.
struct Shared {
    cfg: SessionConfig,
    tls: TlsMode,
    /// Seamless-upgrade connection handover for the listener, if any.
    port: Option<Port>,
}

/// A connection queued to a worker, paired with the per-IP slot guard that must
/// live for the connection's whole lifetime.
enum Job {
    /// Freshly accepted.
    Accepted(TcpStream, common::PeerGuard),
    /// Handed over, mid-session, by the process this one replaced.
    #[cfg(all(unix, feature = "upgrade"))]
    Adopted(crate::upgrade::Adopted, common::PeerGuard),
}

/// Run a blocking accept loop, dispatching connections to `workers` threads.
/// With a handover `port`, the workers also serve connections handed over by
/// the previous process, and hand theirs over when this one is replaced.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run(
    listener: TcpListener,
    cfg: SessionConfig,
    tls: TlsMode,
    workers: usize,
    limiter: Arc<common::PeerLimiter>,
    ready: Option<Sender<()>>,
    shutdown: Shutdown,
    port: Option<Port>,
) -> Result<()> {
    // On-demand ACME (TLS-ALPN-01) can self-deadlock with a single worker: the
    // worker that blocks issuing a certificate needs *another* worker to answer
    // the CA's validation connection to the same server. Force at least two
    // effective workers whenever ACME is active, regardless of user input.
    let workers = workers.max(1);
    #[cfg(feature = "acme")]
    let workers = if matches!(tls, TlsMode::Acme(_)) {
        workers.max(2)
    } else {
        workers
    };
    let shared = Arc::new(Shared { cfg, tls, port });
    // Bound the queue of accepted-but-unserved connections. Each queued stream
    // holds an open descriptor, so an unbounded queue lets a connection burst
    // exhaust the fd limit (which is exactly what melted the server once). The
    // cap is generous — a safety ceiling, not tight backpressure — so it stays
    // well clear of normal concurrency, including the ACME path where one worker
    // blocks on issuance while another answers the validation connection. When
    // the queue is full `send` blocks the accept loop; further connections wait
    // in the kernel backlog and are shed there if it too fills.
    let backlog = workers.saturating_mul(64).clamp(256, 4096);
    let (tx, rx): (SyncSender<Job>, Receiver<Job>) = std::sync::mpsc::sync_channel(backlog);
    let rx = Arc::new(Mutex::new(rx));

    let mut workers_handles = Vec::with_capacity(workers);
    for _ in 0..workers {
        let rx = Arc::clone(&rx);
        let shared = Arc::clone(&shared);
        workers_handles.push(thread::spawn(move || worker_loop(rx, shared)));
    }

    // Connections handed over by the previous process join the same queue.
    #[cfg(all(unix, feature = "upgrade"))]
    if let Some(port) = &shared.port {
        let tx = tx.clone();
        let limiter = Arc::clone(&limiter);
        port.attach(Arc::new(move |adopted: crate::upgrade::Adopted| {
            let ip = adopted.stream.peer_addr().ok().map(|a| a.ip());
            let guard = limiter.admit_always(ip);
            let _ = tx.send(Job::Adopted(adopted, guard));
        }));
    }

    // A shutdown-aware accept loop needs a non-blocking listener so the loop can
    // periodically re-check the shutdown flag instead of parking forever in
    // `accept()`. On Unix an accepted stream does NOT inherit this flag, so
    // workers still receive blocking streams (`serve_blocking` keeps working);
    // we deliberately never set the accepted stream non-blocking.
    listener.set_nonblocking(true)?;

    // The listener (and any redirect listener bound by the caller) is up and the
    // workers are spawned: signal readiness before blocking on accept, so an
    // external coordinator may now drop privileges.
    if let Some(ready) = ready {
        let _ = ready.send(());
    }

    loop {
        if shutdown.is_triggered() {
            break;
        }
        match listener.accept() {
            Ok((stream, _addr)) => {
                // The listener is non-blocking so the accept loop can poll the
                // shutdown flag, but the per-connection code (`serve_blocking`)
                // needs a BLOCKING stream. On Unix the accepted socket does not
                // inherit the flag, but Winsock does, so reset it explicitly for
                // portability rather than relying on non-inheritance.
                let _ = stream.set_nonblocking(false);
                // Enforce the per-IP cap before queueing. `continue` drops
                // `stream`, closing the over-limit connection (shed silently,
                // like the global caps).
                let guard = match limiter.admit(stream.peer_addr().ok().map(|a| a.ip())) {
                    Some(g) => g,
                    None => continue,
                };
                if tx.send(Job::Accepted(stream, guard)).is_err() {
                    break;
                }
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                thread::sleep(common::SHUTDOWN_POLL);
            }
            Err(e) => {
                if common::note_accept_error("accept error", &e) {
                    thread::sleep(common::ACCEPT_BACKOFF);
                }
            }
        }
    }

    // Draining: close the job channel so workers finish their queued and
    // in-flight connections and then exit as the channel empties. Each
    // connection self-terminates within `IO_TIMEOUT` (or, during an upgrade,
    // is handed over at its next idle point), so the join is bounded. The
    // handover sink holds a sender too: release it first.
    #[cfg(all(unix, feature = "upgrade"))]
    if let Some(port) = &shared.port {
        port.detach();
    }
    drop(tx);
    for h in workers_handles {
        let _ = h.join();
    }
    // During an upgrade, the run must also cover the redirect listener's
    // connections (which live on their own threads): returning ends the run,
    // and an exec then replaces the process under them.
    #[cfg(all(unix, feature = "upgrade"))]
    if let Some(port) = &shared.port {
        redirect_drain::wait(&limiter, port);
    }
    Ok(())
}

/// Lets the main accept loop wait for its sibling redirect listener's
/// connections during an upgrade.
///
/// The two loops of one [`Server::run`](crate::Server::run) share nothing but
/// their per-IP limiter, so the redirect loop registers its in-flight counter
/// under that limiter's identity. A [`Weak`](std::sync::Weak) reference keeps
/// the allocation (hence the identity) from being reused while registered.
#[cfg(all(unix, feature = "upgrade"))]
mod redirect_drain {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex, Weak};
    use std::time::Duration;

    use crate::rt::common::{PeerLimiter, Port};
    use crate::upgrade::Migration;

    type Entry = (Weak<PeerLimiter>, Arc<AtomicUsize>);

    static INFLIGHT: Mutex<Vec<Entry>> = Mutex::new(Vec::new());

    /// How often the wait re-checks the counters.
    const POLL: Duration = Duration::from_millis(10);

    fn entries() -> std::sync::MutexGuard<'static, Vec<Entry>> {
        INFLIGHT.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Register a redirect loop's in-flight counter (dropping stale entries).
    pub(super) fn register(limiter: &Arc<PeerLimiter>, inflight: &Arc<AtomicUsize>) {
        let mut entries = entries();
        entries.retain(|(l, _)| l.strong_count() > 0);
        entries.push((Arc::downgrade(limiter), Arc::clone(inflight)));
    }

    /// While connections are being handed over, wait for the redirect
    /// connections sharing `limiter` to be handed over or finished. Bounded by
    /// the migration deadline: past it an exec handover closes them at their
    /// next tick, and a spawn handover leaves them to finish here.
    pub(super) fn wait(limiter: &Arc<PeerLimiter>, port: &Port) {
        let weak = Arc::downgrade(limiter);
        let counters: Vec<Arc<AtomicUsize>> = entries()
            .iter()
            .filter(|(l, _)| l.ptr_eq(&weak))
            .map(|(_, c)| Arc::clone(c))
            .collect();
        while counters.iter().any(|c| c.load(Ordering::Acquire) > 0)
            && port.status() != Migration::Serve
        {
            std::thread::sleep(POLL);
        }
    }
}

fn worker_loop(rx: Arc<Mutex<Receiver<Job>>>, shared: Arc<Shared>) {
    loop {
        let received = {
            let lock = match rx.lock() {
                Ok(g) => g,
                Err(_) => return,
            };
            lock.recv()
        };
        let Ok(job) = received else {
            return;
        };
        // Isolate each connection: a panic while serving one client must not
        // kill the worker thread, which would permanently shrink the pool and,
        // once every worker died, wedge the whole server. The per-IP slot guard
        // lives for the whole connection: it is dropped (releasing the slot)
        // only after the handler returns — even if it panics.
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match job {
            Job::Accepted(stream, _guard) => handle(stream, &shared),
            #[cfg(all(unix, feature = "upgrade"))]
            Job::Adopted(adopted, _guard) => handle_adopted(adopted, &shared),
        }));
        match result {
            Ok(Ok(())) => {}
            Ok(Err(e)) if cfg!(debug_assertions) => {
                eprintln!("httpsd: connection ended: {e}");
            }
            Ok(Err(_)) => {}
            Err(_) => eprintln!("httpsd: worker recovered from a panic while serving a connection"),
        }
    }
}

fn handle(mut stream: TcpStream, shared: &Shared) -> Result<()> {
    stream.set_nodelay(true).ok();
    common::apply_timeouts(&stream);

    let port = shared.port.as_ref();
    match &shared.tls {
        TlsMode::Plain => {
            let mut session = Session::plain(shared.cfg.clone());
            serve_blocking(&mut stream, &mut session, port)
        }
        #[cfg(feature = "tls")]
        TlsMode::Static(reloadable) => {
            // Read the acceptor in effect right now, so a mid-run reload is
            // picked up by subsequent connections.
            let acc = reloadable.current();
            let tls = acc.accept()?;
            let mut session = Session::tls(shared.cfg.clone(), tls);
            serve_blocking(&mut stream, &mut session, port)
        }
        #[cfg(feature = "acme")]
        TlsMode::Acme(mgr) => handle_acme(stream, shared, mgr),
    }
}

/// Serve a connection handed over by the previous process: rebuild its session
/// (TLS under the matching certificate) and carry on where it stopped. On any
/// mismatch the connection is closed — the client sees an idle keep-alive
/// connection close, which it handles by reconnecting.
#[cfg(all(unix, feature = "upgrade"))]
fn handle_adopted(adopted: crate::upgrade::Adopted, shared: &Shared) -> Result<()> {
    use crate::error::Error;
    let mut stream = adopted.stream;
    let _ = stream.set_nonblocking(false);
    stream.set_nodelay(true).ok();
    common::apply_timeouts(&stream);
    let state = Session::decode_state(&adopted.state)?;
    let cfg = shared.cfg.clone();
    let mut session = match (&shared.tls, state.tls) {
        (TlsMode::Plain, None) => Session::import_plain(cfg, state.engine),
        #[cfg(feature = "tls")]
        (TlsMode::Static(reloadable), Some(tls)) => {
            let tls = reloadable.current().import(tls)?;
            Session::import_tls(cfg, tls, state.engine)
        }
        #[cfg(feature = "acme")]
        (TlsMode::Acme(mgr), Some(tls)) => {
            // Import once to learn the SNI, then under that host's identity
            // (from the cache or disk; never issuing here).
            let sni = mgr.self_signed().import(tls)?.server_name();
            let loopback = stream
                .peer_addr()
                .map(|a| a.ip().is_loopback())
                .unwrap_or(false);
            let acceptor = match mgr.choose_cached(sni.as_deref(), loopback) {
                CertChoice::Serve(acceptor) => acceptor,
                CertChoice::Reject => return Ok(()),
            };
            Session::import_tls(cfg, acceptor.import(tls)?, state.engine)
        }
        _ => {
            return Err(Error::Upgrade(
                "a handed-over connection does not match this server's TLS mode".into(),
            ));
        }
    };
    common::serve_resumed(&mut stream, &mut session, shared.port.as_ref())
}

#[cfg(feature = "acme")]
fn handle_acme(
    mut stream: TcpStream,
    shared: &Shared,
    mgr: &crate::acme::AcmeManager,
) -> Result<()> {
    // Peek the ClientHello, then choose a certificate by SNI/ALPN.
    let Some((initial, info)) = route::read_client_hello(&mut stream)? else {
        return Ok(()); // not TLS / closed early / handshake-phase deadline
    };
    // `read_client_hello` clamped the read timeout to its own deadline; restore
    // the normal inactivity timeout for the rest of the connection.
    common::apply_timeouts(&stream);
    let loopback = stream
        .peer_addr()
        .map(|a| a.ip().is_loopback())
        .unwrap_or(false);

    let acceptor = match route::choose(mgr, &info, loopback) {
        CertChoice::Serve(acceptor) => acceptor,
        CertChoice::Reject => return Ok(()), // close without a cert
    };
    let tls = acceptor.accept()?;
    let mut session = Session::tls(shared.cfg.clone(), tls);
    crate::rt::common::serve_blocking_prefed(
        &mut stream,
        &mut session,
        &initial,
        shared.port.as_ref(),
    )
}

/// Accept loop for the plain-HTTP listener (redirects + ACME HTTP-01). It spawns
/// a thread per connection — these are short-lived (read a request, reply, close)
/// — but caps how many run at once so a flood can't spawn unbounded threads.
pub(crate) fn run_http_redirect(
    listener: TcpListener,
    ctx: HttpCtx,
    limiter: Arc<common::PeerLimiter>,
    shutdown: Shutdown,
    port: Option<Port>,
) {
    /// Maximum redirect connections served concurrently; excess is shed.
    const MAX_INFLIGHT: usize = 256;

    let ctx = Arc::new(ctx);
    let inflight = Arc::new(AtomicUsize::new(0));
    let port = port.map(Arc::new);
    #[cfg(all(unix, feature = "upgrade"))]
    if port.is_some() {
        redirect_drain::register(&limiter, &inflight);
    }

    // Connections handed over by the previous process each get a thread too
    // (counted, but never shed: they were already admitted).
    #[cfg(all(unix, feature = "upgrade"))]
    if let Some(p) = &port {
        let ctx = Arc::clone(&ctx);
        let inflight = Arc::clone(&inflight);
        let limiter = Arc::clone(&limiter);
        let thread_port = Arc::clone(p);
        p.attach(Arc::new(move |adopted: crate::upgrade::Adopted| {
            let guard = limiter.admit_always(adopted.stream.peer_addr().ok().map(|a| a.ip()));
            inflight.fetch_add(1, Ordering::Relaxed);
            let ctx = Arc::clone(&ctx);
            let inflight = Arc::clone(&inflight);
            let port = Arc::clone(&thread_port);
            thread::spawn(move || {
                let _guard = guard;
                if let Err(e) = redirect::serve_adopted(adopted, &ctx, Some(&port))
                    && cfg!(debug_assertions)
                {
                    eprintln!("httpsd: http connection ended: {e}");
                }
                // Release: publishes the handover (if any) to `redirect_drain`.
                inflight.fetch_sub(1, Ordering::Release);
            });
        }));
    }
    // Non-blocking so the loop can re-check the shutdown flag rather than
    // parking in `accept()`. Accepted streams do not inherit the flag, so the
    // per-connection serving stays blocking.
    if listener.set_nonblocking(true).is_err() {
        return;
    }
    loop {
        if shutdown.is_triggered() {
            // Redirect connections are sub-second (or, idle between requests,
            // handed over during an upgrade); we simply stop accepting and let
            // this thread end (it is not joined by the caller). During an
            // upgrade the main accept loop waits for the in-flight ones (see
            // `redirect_drain`), so an exec cannot cut them.
            #[cfg(all(unix, feature = "upgrade"))]
            if let Some(port) = &port {
                port.detach();
            }
            break;
        }
        match listener.accept() {
            Ok((mut stream, _addr)) => {
                // Reset the accepted socket to blocking (Winsock inherits the
                // listener's non-blocking flag; Unix does not) — the redirect
                // serve loop is blocking like the main path.
                let _ = stream.set_nonblocking(false);
                common::apply_timeouts(&stream);
                stream.set_nodelay(true).ok();
                // Enforce the per-IP cap; `continue` drops the connection.
                let guard = match limiter.admit(stream.peer_addr().ok().map(|a| a.ip())) {
                    Some(g) => g,
                    None => continue,
                };
                // Shed load past the cap by closing the connection (drop).
                if inflight.fetch_add(1, Ordering::Relaxed) >= MAX_INFLIGHT {
                    inflight.fetch_sub(1, Ordering::Relaxed);
                    continue;
                }
                let ctx = Arc::clone(&ctx);
                let inflight = Arc::clone(&inflight);
                let port = port.clone();
                thread::spawn(move || {
                    // Hold the per-IP slot until the redirect finishes.
                    let _guard = guard;
                    if let Err(e) = redirect::serve(&mut stream, &ctx, port.as_deref())
                        && cfg!(debug_assertions)
                    {
                        eprintln!("httpsd: http connection ended: {e}");
                    }
                    inflight.fetch_sub(1, Ordering::Release);
                });
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                thread::sleep(common::SHUTDOWN_POLL);
            }
            Err(e) => {
                if common::note_accept_error("http accept error", &e) {
                    thread::sleep(common::ACCEPT_BACKOFF);
                }
            }
        }
    }
}
