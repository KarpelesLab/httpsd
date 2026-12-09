//! Runtime drivers: the glue that moves bytes between real sockets and the
//! sans-I/O [`Session`](crate::session::Session).
//!
//! All drivers share the same [`Server`] builder and the same protocol core;
//! they differ only in how they wait for and perform socket I/O:
//!
//! - [`Server::run`] — blocking accept loop + worker thread pool (`rt-threadpool`).
//! - [`Server::run_tokio`] — async tasks on a tokio runtime (`rt-tokio`).
//! - [`Server::run_mio`] — single-thread readiness event loop (`rt-mio`).

use std::net::ToSocketAddrs;
use std::sync::Arc;

use crate::error::{Error, Result};
use crate::handler::Handler;
use crate::proto::{Request, Response, StatusCode};
#[cfg(any(
    feature = "rt-threadpool",
    feature = "rt-tokio",
    feature = "rt-mio",
    feature = "h3"
))]
use crate::session::SessionConfig;
use crate::static_files::StaticFiles;

#[cfg(feature = "compress")]
use crate::compress;
#[cfg(feature = "tls")]
use crate::tls::{ReloadableAcceptor, TlsAcceptor};

#[cfg(any(feature = "rt-threadpool", feature = "rt-tokio", feature = "rt-mio"))]
pub(crate) mod common;
#[cfg(feature = "rt-threadpool")]
pub(crate) mod redirect;
#[cfg(all(feature = "acme", feature = "rt-threadpool"))]
pub(crate) mod route;
pub(crate) mod shutdown;

pub use shutdown::Shutdown;

#[cfg(feature = "rt-mio")]
mod mio;
#[cfg(feature = "h3")]
pub(crate) mod quic;
#[cfg(feature = "rt-threadpool")]
mod threadpool;
#[cfg(feature = "rt-tokio")]
mod tokio;

#[cfg(feature = "acme")]
use crate::acme::AcmeManager;

/// How the main listener terminates TLS.
#[cfg(feature = "rt-threadpool")]
pub(crate) enum TlsMode {
    /// Plain HTTP, no TLS.
    Plain,
    /// A single static certificate (reloadable from disk on SIGHUP).
    #[cfg(feature = "tls")]
    Static(ReloadableAcceptor),
    /// Per-connection certificates via ACME (SNI-routed).
    #[cfg(feature = "acme")]
    Acme(AcmeManager),
}

/// A handle to a running server's reloadable certificate sources. Obtained from
/// [`Server::reload_handle`] and used (e.g. from a SIGHUP handler) to pick up
/// renewed certificates without a restart: it clears the ACME cache and re-reads
/// any static certificate files.
///
/// All fields are `Arc`-backed, so the handle is cheap to clone and `Send +
/// Sync` — it can move into a watcher thread.
#[derive(Clone)]
pub struct ReloadHandle {
    #[cfg(feature = "acme")]
    acme: Option<AcmeManager>,
    #[cfg(feature = "tls")]
    tls: Option<ReloadableAcceptor>,
}

impl ReloadHandle {
    /// Reload every source. Best-effort: it attempts all of them and returns the
    /// first error (only the static file re-read can fail; the ACME cache clear
    /// cannot).
    pub fn reload(&self) -> Result<()> {
        #[cfg(feature = "acme")]
        if let Some(mgr) = &self.acme {
            mgr.reload();
        }
        #[cfg(feature = "tls")]
        if let Some(tls) = &self.tls {
            tls.reload()?;
        }
        Ok(())
    }
}

/// A default handler used when none is configured: replies `404` to everything.
fn not_found(_req: &Request) -> Response {
    Response::status(StatusCode::NOT_FOUND)
}

/// A configured HTTP(S) server, ready to [`run`](Server::run).
///
/// Build it with [`Server::bind`], attach a [`Handler`] (or
/// [`serve_dir`](Server::serve_dir)), optionally enable TLS, then call one of
/// the `run*` methods for the runtime you compiled in.
pub struct Server {
    // Only read by the `run*` methods, which need a runtime feature.
    #[cfg_attr(
        not(any(
            feature = "rt-threadpool",
            feature = "rt-tokio",
            feature = "rt-mio",
            feature = "h3"
        )),
        allow(dead_code)
    )]
    addrs: Vec<std::net::SocketAddr>,
    handler: Arc<dyn Handler>,
    server_name: Option<String>,
    workers: usize,
    /// Cap on concurrent connections from a single client IP (0 = unlimited).
    max_conns_per_ip: u32,
    /// Request size limits (header block, buffered body) for every protocol.
    limits: crate::proto::Limits,
    /// Lenient HTTP/1 request parsing.
    lenient_h1: bool,
    #[cfg(feature = "tls")]
    tls: Option<ReloadableAcceptor>,
    #[cfg(feature = "compress")]
    compression: compress::Options,
    /// `Strict-Transport-Security` value sent on secure responses, if any.
    hsts: Option<String>,
    /// `Alt-Svc` value advertising alternative services (e.g. HTTP/3), if any.
    alt_svc: Option<String>,
    /// Serve content over plain HTTP instead of redirecting to HTTPS.
    allow_http: bool,
    /// Optional plain-HTTP listener address(es) for redirects + ACME HTTP-01.
    http_addrs: Vec<std::net::SocketAddr>,
    #[cfg(feature = "acme")]
    acme: Option<AcmeManager>,
    /// Optional one-shot notifier fired once all of this server's listeners are
    /// bound, before it begins serving. Used to coordinate privilege dropping
    /// across the (separate) TCP and HTTP/3 servers — see
    /// [`notify_bound`](Server::notify_bound).
    #[cfg(any(feature = "rt-threadpool", feature = "h3"))]
    ready_tx: Option<std::sync::mpsc::Sender<()>>,
    /// Optional graceful-shutdown handle. When triggered, the runtime stops
    /// accepting, drains in-flight connections (bounded by a grace period), and
    /// returns from `run*`. `None` preserves the run-forever behavior.
    shutdown: Option<Shutdown>,
    /// Seamless-upgrade coordination: inherited sockets to take over, and the
    /// handle that hands this server's sockets to a new process.
    #[cfg(all(unix, feature = "upgrade"))]
    upgrade: Option<crate::upgrade::Upgrade>,
}

impl Server {
    /// Resolve and remember the listen address(es). Does not bind yet.
    pub fn bind(addr: impl ToSocketAddrs) -> Result<Server> {
        let addrs: Vec<_> = addr.to_socket_addrs()?.collect();
        if addrs.is_empty() {
            return Err(Error::Config("no socket address resolved".into()));
        }
        Ok(Server {
            addrs,
            handler: Arc::new(not_found),
            server_name: Some(concat!("httpsd/", env!("CARGO_PKG_VERSION")).to_owned()),
            workers: default_workers(),
            max_conns_per_ip: 0,
            limits: crate::proto::Limits::default(),
            lenient_h1: false,
            #[cfg(feature = "tls")]
            tls: None,
            #[cfg(feature = "compress")]
            compression: compress::Options::default(),
            hsts: None,
            alt_svc: None,
            allow_http: false,
            http_addrs: Vec::new(),
            #[cfg(feature = "acme")]
            acme: None,
            #[cfg(any(feature = "rt-threadpool", feature = "h3"))]
            ready_tx: None,
            shutdown: None,
            #[cfg(all(unix, feature = "upgrade"))]
            upgrade: None,
        })
    }

    /// Set the request handler.
    pub fn handler<H: Handler + 'static>(mut self, handler: H) -> Server {
        self.handler = Arc::new(handler);
        self
    }

    /// Set the request handler from an existing `Arc`.
    pub fn handler_arc(mut self, handler: Arc<dyn Handler>) -> Server {
        self.handler = handler;
        self
    }

    /// Serve static files from `root` (convenience for a [`StaticFiles`] handler).
    pub fn serve_dir(self, root: impl Into<std::path::PathBuf>) -> Server {
        self.handler(StaticFiles::new(root))
    }

    /// Set the number of worker threads for the thread-pool runtime.
    pub fn workers(mut self, workers: usize) -> Server {
        self.workers = workers.max(1);
        self
    }

    /// Cap the number of concurrent connections from a single client IP (0 =
    /// unlimited, the default). Applies to the TCP runtimes and the HTTP redirect
    /// listener; a single source that exceeds the cap has further connections
    /// dropped so it cannot exhaust the global connection budget.
    pub fn max_conns_per_ip(mut self, max: u32) -> Server {
        self.max_conns_per_ip = max;
        self
    }

    /// Set the request size [`Limits`](crate::proto::Limits) (request line +
    /// header block, and buffered request body) applied on every protocol and
    /// runtime. Defaults to 64 KiB of headers and a 16 MiB body.
    pub fn limits(mut self, limits: crate::proto::Limits) -> Server {
        self.limits = limits;
        self
    }

    /// Set the maximum buffered request body size, in bytes (default 16 MiB).
    /// A larger body is refused with `413 Content Too Large`. Shorthand for
    /// adjusting [`limits`](Server::limits).
    pub fn max_body_bytes(mut self, max: usize) -> Server {
        self.limits.max_body_bytes = max;
        self
    }

    /// Parse HTTP/1 requests leniently (off by default): accept bare-LF line
    /// endings and colon-less header lines, and expose each request's head as
    /// received via [`Request::raw_head`](crate::Request::raw_head). Meant for
    /// emulating servers with looser parsers, such as PHP's built-in server.
    /// Don't enable it behind a proxy — see
    /// [`H1Conn::set_lenient`](crate::proto::H1Conn::set_lenient).
    pub fn lenient_h1(mut self, on: bool) -> Server {
        self.lenient_h1 = on;
        self
    }

    /// Set the `Server` response header value (`None` to omit it).
    pub fn server_name(mut self, name: Option<String>) -> Server {
        self.server_name = name;
        self
    }

    /// Enable TLS with the given acceptor (turns the server into HTTPS). The
    /// acceptor is fixed — its certificate cannot be reloaded at runtime; use
    /// [`tls_reloadable`](Server::tls_reloadable) for that.
    #[cfg(feature = "tls")]
    pub fn tls(mut self, acceptor: TlsAcceptor) -> Server {
        self.tls = Some(ReloadableAcceptor::fixed(acceptor));
        self
    }

    /// Enable TLS with a [`ReloadableAcceptor`], whose certificate files can be
    /// re-read at runtime (e.g. on SIGHUP) via the [`ReloadHandle`] returned by
    /// [`reload_handle`](Server::reload_handle).
    #[cfg(feature = "tls")]
    pub fn tls_reloadable(mut self, acceptor: ReloadableAcceptor) -> Server {
        self.tls = Some(acceptor);
        self
    }

    /// Configure response compression.
    #[cfg(feature = "compress")]
    pub fn compression(mut self, options: compress::Options) -> Server {
        self.compression = options;
        self
    }

    /// Set the `Strict-Transport-Security` header value sent on secure
    /// responses (e.g. `"max-age=31536000"`), or `None` to omit it. Never sent
    /// over plain HTTP.
    pub fn hsts(mut self, value: Option<String>) -> Server {
        self.hsts = value;
        self
    }

    /// Serve content over plain HTTP instead of redirecting to HTTPS. Off by
    /// default — this server upgrades HTTP requests to HTTPS.
    pub fn allow_http(mut self, allow: bool) -> Server {
        self.allow_http = allow;
        self
    }

    /// Also bind a plain-HTTP listener (e.g. port 80) that redirects to HTTPS
    /// and serves ACME HTTP-01 challenges. Runs on its own thread under
    /// [`run`](Server::run).
    pub fn http_redirect(mut self, addr: impl ToSocketAddrs) -> Result<Server> {
        self.http_addrs = addr.to_socket_addrs()?.collect();
        Ok(self)
    }

    /// Enable automatic certificates via ACME, routed per-connection by SNI.
    /// Takes precedence over a static [`tls`](Server::tls) acceptor. Currently
    /// served by the thread-pool runtime ([`run`](Server::run)).
    #[cfg(feature = "acme")]
    pub fn acme(mut self, manager: AcmeManager) -> Server {
        self.acme = Some(manager);
        self
    }

    /// Set the `Alt-Svc` header value (e.g. advertising HTTP/3) sent on
    /// responses, or `None` to omit it.
    pub fn alt_svc(mut self, value: Option<String>) -> Server {
        self.alt_svc = value;
        self
    }

    /// Register a notifier fired exactly once, after every listener this server
    /// owns has been bound, just before it starts serving. This lets an external
    /// coordinator wait until all privileged binds are done before dropping
    /// privileges. The TCP runtime ([`run`](Server::run)) signals once both the
    /// main listener and any HTTP redirect listener are bound; the HTTP/3
    /// runtime ([`run_h3`](Server::run_h3)) signals once its UDP socket is bound.
    #[cfg(any(feature = "rt-threadpool", feature = "h3"))]
    pub fn notify_bound(mut self, tx: std::sync::mpsc::Sender<()>) -> Server {
        self.ready_tx = Some(tx);
        self
    }

    /// Install a [`Shutdown`] handle. When triggered, `run*` stops accepting,
    /// drains in-flight connections (up to a grace period), and returns `Ok(())`.
    pub fn graceful(mut self, shutdown: Shutdown) -> Server {
        self.shutdown = Some(shutdown);
        self
    }

    /// Take part in seamless binary upgrades through `upgrade` (see the
    /// [`upgrade`](crate::upgrade) module). The server takes over the matching
    /// socket inherited from the process this one replaced instead of binding a
    /// new one, and hands its sockets over when `upgrade` starts a new process —
    /// at which point it stops accepting, moves its open HTTP/1 connections to
    /// the new process as they become idle (every TCP runtime; HTTP/2 ones
    /// are finished), and `run*` returns.
    #[cfg(all(unix, feature = "upgrade"))]
    pub fn upgrade(mut self, upgrade: crate::upgrade::Upgrade) -> Server {
        self.upgrade = Some(upgrade);
        self
    }

    /// Obtain a [`ReloadHandle`] for this server's reloadable certificate
    /// sources (its ACME manager and/or static [`ReloadableAcceptor`]). Call it
    /// after configuring TLS/ACME; the handle can move into a signal watcher and
    /// reload certificates without a restart. Works regardless of the cert kind,
    /// so the caller need not know whether ACME or a static file backs the server.
    pub fn reload_handle(&self) -> ReloadHandle {
        ReloadHandle {
            #[cfg(feature = "acme")]
            acme: self.acme.clone(),
            #[cfg(feature = "tls")]
            tls: self.tls.clone(),
        }
    }

    /// Build the shared session configuration.
    #[cfg(any(
        feature = "rt-threadpool",
        feature = "rt-tokio",
        feature = "rt-mio",
        feature = "h3"
    ))]
    fn session_config(&self) -> SessionConfig {
        SessionConfig {
            handler: Arc::clone(&self.handler),
            limits: self.limits,
            server_name: self.server_name.clone(),
            hsts: self.hsts.clone(),
            alt_svc: self.alt_svc.clone(),
            #[cfg(feature = "compress")]
            compression: self.compression,
            lenient_h1: self.lenient_h1,
        }
    }

    /// Build the context for the plain-HTTP listener.
    #[cfg(feature = "rt-threadpool")]
    fn http_ctx(&self) -> redirect::HttpCtx {
        redirect::HttpCtx {
            allow_http: self.allow_http,
            server_name: self.server_name.clone(),
            limits: self.limits,
            content: self.allow_http.then(|| Arc::clone(&self.handler)),
            #[cfg(feature = "acme")]
            acme: self.acme.clone(),
            #[cfg(feature = "compress")]
            compression: self.compression,
        }
    }

    /// Pick how the main listener terminates TLS.
    #[cfg(feature = "rt-threadpool")]
    fn tls_mode(&self) -> TlsMode {
        #[cfg(feature = "acme")]
        if let Some(mgr) = &self.acme {
            return TlsMode::Acme(mgr.clone());
        }
        #[cfg(feature = "tls")]
        if let Some(acc) = &self.tls {
            return TlsMode::Static(acc.clone());
        }
        TlsMode::Plain
    }

    /// Run on the blocking thread-pool runtime. Blocks the calling thread.
    /// If an HTTP redirect listener is configured, it runs on its own thread.
    #[cfg(feature = "rt-threadpool")]
    pub fn run(self) -> Result<()> {
        let shutdown = self.shutdown.clone().unwrap_or_default();
        let run = self.begin_run(&shutdown);
        let (listener, port) = run.tcp_with_port(TcpRole::Main, &self.addrs)?;
        let cfg = self.session_config();
        let tls_mode = self.tls_mode();
        let limiter = common::PeerLimiter::new(self.max_conns_per_ip);

        let redirect = if self.http_addrs.is_empty() {
            None
        } else {
            let (http, http_port) = run.tcp_with_port(TcpRole::Redirect, &self.http_addrs)?;
            let ctx = self.http_ctx();
            let redirect_limiter = Arc::clone(&limiter);
            let redirect_shutdown = shutdown.clone();
            Some(std::thread::spawn(move || {
                threadpool::run_http_redirect(
                    http,
                    ctx,
                    redirect_limiter,
                    redirect_shutdown,
                    http_port,
                )
            }))
        };

        // Both the main listener and (if any) the redirect listener are now
        // bound; the readiness signal is emitted inside `threadpool::run` right
        // before the accept loop.
        let result = threadpool::run(
            listener,
            cfg,
            tls_mode,
            self.workers,
            limiter,
            self.ready_tx,
            shutdown,
            port,
        );
        // The redirect loop stops on the same shutdown signal (within one
        // accept poll); during an upgrade it returns only once its
        // connections were handed over or finished, so the run (and an exec)
        // waits for them. If the main loop failed, the shutdown may never
        // come: leave the redirect loop running, as before.
        if let (Ok(()), Some(redirect)) = (&result, redirect) {
            let _ = redirect.join();
        }
        run.finish(result)
    }

    /// Run on a tokio runtime. Requires being called from within a tokio
    /// runtime context (e.g. under `#[tokio::main]`).
    #[cfg(feature = "rt-tokio")]
    pub async fn run_tokio(self) -> Result<()> {
        let cfg = self.session_config();
        let limiter = common::PeerLimiter::new(self.max_conns_per_ip);
        let shutdown = self.shutdown.clone().unwrap_or_default();
        let run = self.begin_run(&shutdown);
        let (listener, port) = run.tcp_loop(TcpRole::Main, &self.addrs)?;
        let result = tokio::run(
            listener,
            cfg,
            limiter,
            #[cfg(feature = "tls")]
            self.tls,
            shutdown,
            port,
        )
        .await;
        // An exec handover blocks here until the exec replaces the process;
        // keep that off the async worker threads.
        ::tokio::task::spawn_blocking(move || run.finish(result))
            .await
            .unwrap_or_else(|e| Err(Error::Io(std::io::Error::other(e))))
    }

    /// Run on a single-thread mio readiness event loop. Blocks the calling
    /// thread.
    #[cfg(feature = "rt-mio")]
    pub fn run_mio(self) -> Result<()> {
        let cfg = self.session_config();
        let limiter = common::PeerLimiter::new(self.max_conns_per_ip);
        let shutdown = self.shutdown.clone().unwrap_or_default();
        let run = self.begin_run(&shutdown);
        let (listener, port) = run.tcp_loop(TcpRole::Main, &self.addrs)?;
        let result = mio::run(
            listener,
            cfg,
            limiter,
            #[cfg(feature = "tls")]
            self.tls,
            shutdown,
            port,
        );
        run.finish(result)
    }

    /// Run an HTTP/3 server on a QUIC/UDP event loop, listening on the same
    /// address(es) as the TCP server (but over UDP). HTTP/3 is always encrypted.
    ///
    /// Under ACME, certificates are selected per-connection by peeking the SNI
    /// from the client's QUIC Initial datagrams (a ClientHello with a
    /// post-quantum key share spans two, so the first is held until the second
    /// arrives); the QUIC loop serves already-issued certs (the TCP path does
    /// the issuing). With a
    /// static [`tls`](Server::tls) acceptor, that one certificate is used.
    /// Blocks the calling thread.
    #[cfg(feature = "h3")]
    pub fn run_h3(self) -> Result<()> {
        let certs = self.h3_cert_source()?;
        let cfg = self.session_config();
        let shutdown = self.shutdown.clone().unwrap_or_default();
        let run = self.begin_run(&shutdown);
        let socket = run.udp(&self.addrs)?;
        let control = run.quic_control(&socket, &shutdown)?;
        let result = quic::run_with(socket, cfg, certs, self.ready_tx, shutdown, control);
        run.finish(result)
    }

    #[cfg(feature = "h3")]
    fn h3_cert_source(&self) -> Result<quic::CertSource> {
        #[cfg(feature = "acme")]
        if let Some(mgr) = &self.acme {
            return Ok(quic::CertSource::Acme(mgr.clone()));
        }
        #[cfg(feature = "tls")]
        if let Some(acc) = &self.tls {
            return Ok(quic::CertSource::Static(acc.clone()));
        }
        Err(Error::Config(
            "HTTP/3 requires TLS: a static cert via .tls(), or ACME via .acme()".into(),
        ))
    }
}

/// Which TCP socket of a server is being bound.
#[cfg(any(feature = "rt-threadpool", feature = "rt-tokio", feature = "rt-mio"))]
#[derive(Clone, Copy)]
enum TcpRole {
    /// The main listener.
    Main,
    /// The plain-HTTP redirect listener.
    #[cfg_attr(not(feature = "rt-threadpool"), allow(dead_code))]
    Redirect,
}

#[cfg(all(
    unix,
    feature = "upgrade",
    any(feature = "rt-threadpool", feature = "rt-tokio", feature = "rt-mio")
))]
impl TcpRole {
    fn upgrade_role(self) -> crate::upgrade::Role {
        match self {
            TcpRole::Main => crate::upgrade::Role::Tcp,
            TcpRole::Redirect => crate::upgrade::Role::Redirect,
        }
    }
}

/// The connection-handover port of the event-loop runtimes (tokio, mio). Open
/// connections move across upgrades where sessions can be exported, which the
/// session layer currently builds along with `rt-threadpool`; elsewhere there
/// is never a port.
#[cfg(all(
    unix,
    feature = "upgrade",
    feature = "rt-threadpool",
    any(feature = "rt-tokio", feature = "rt-mio")
))]
pub(crate) type LoopPort = crate::upgrade::ConnPort;
#[cfg(all(
    any(feature = "rt-tokio", feature = "rt-mio"),
    not(all(unix, feature = "upgrade", feature = "rt-threadpool"))
))]
pub(crate) type LoopPort = std::convert::Infallible;

/// One `run*` call's binding and lifetime: with the `upgrade` feature it takes
/// over inherited sockets and registers with the [`Upgrade`] handle; without
/// it, it simply binds.
///
/// [`Upgrade`]: crate::upgrade::Upgrade
#[cfg(any(
    feature = "rt-threadpool",
    feature = "rt-tokio",
    feature = "rt-mio",
    feature = "h3"
))]
struct Run {
    #[cfg(all(unix, feature = "upgrade"))]
    guard: Option<crate::upgrade::RunGuard>,
}

#[cfg(any(
    feature = "rt-threadpool",
    feature = "rt-tokio",
    feature = "rt-mio",
    feature = "h3"
))]
impl Server {
    #[cfg_attr(not(all(unix, feature = "upgrade")), allow(unused_variables))]
    fn begin_run(&self, shutdown: &Shutdown) -> Run {
        Run {
            #[cfg(all(unix, feature = "upgrade"))]
            guard: self.upgrade.as_ref().map(|u| u.begin_run(shutdown)),
        }
    }
}

#[cfg(any(
    feature = "rt-threadpool",
    feature = "rt-tokio",
    feature = "rt-mio",
    feature = "h3"
))]
impl Run {
    /// Bind (or take over) a TCP listener for an event-loop runtime (tokio,
    /// mio), with its handover port where open connections can move across
    /// upgrades; otherwise those handed over for it are closed.
    #[cfg(any(feature = "rt-tokio", feature = "rt-mio"))]
    fn tcp_loop(
        &self,
        role: TcpRole,
        addrs: &[std::net::SocketAddr],
    ) -> Result<(std::net::TcpListener, Option<LoopPort>)> {
        #[cfg(all(unix, feature = "upgrade", feature = "rt-threadpool"))]
        if let Some(guard) = &self.guard {
            return guard.tcp_listener(role.upgrade_role(), addrs, true);
        }
        #[cfg(all(unix, feature = "upgrade", not(feature = "rt-threadpool")))]
        if let Some(guard) = &self.guard {
            return Ok((
                guard.tcp_listener(role.upgrade_role(), addrs, false)?.0,
                None,
            ));
        }
        let _ = role;
        Ok((std::net::TcpListener::bind(addrs)?, None))
    }

    /// Bind (or take over) a TCP listener whose open connections move across
    /// upgrades: also returns its handover port (with an upgrade handle).
    #[cfg(feature = "rt-threadpool")]
    fn tcp_with_port(
        &self,
        role: TcpRole,
        addrs: &[std::net::SocketAddr],
    ) -> Result<(std::net::TcpListener, Option<common::Port>)> {
        #[cfg(all(unix, feature = "upgrade"))]
        if let Some(guard) = &self.guard {
            return guard.tcp_listener(role.upgrade_role(), addrs, true);
        }
        let _ = role;
        Ok((std::net::TcpListener::bind(addrs)?, None))
    }

    #[cfg(feature = "h3")]
    fn udp(&self, addrs: &[std::net::SocketAddr]) -> Result<std::net::UdpSocket> {
        #[cfg(all(unix, feature = "upgrade"))]
        if let Some(guard) = &self.guard {
            return guard.udp_socket(crate::upgrade::Role::Quic, addrs);
        }
        Ok(std::net::UdpSocket::bind(addrs)?)
    }

    /// With an upgrade handle: the control channel of the HTTP/3 loop about
    /// to run on `socket`, registered so its connections move across
    /// upgrades (`shutdown` stops it once they have).
    #[cfg(feature = "h3")]
    #[cfg_attr(not(all(unix, feature = "upgrade")), allow(unused_variables))]
    fn quic_control(
        &self,
        socket: &std::net::UdpSocket,
        shutdown: &Shutdown,
    ) -> Result<Option<quic::LoopControl>> {
        #[cfg(all(unix, feature = "upgrade"))]
        if let Some(guard) = &self.guard {
            let (handle, control) = quic::control(socket, guard.quic_generation());
            guard.quic_loop(socket.local_addr()?, handle, shutdown.clone());
            return Ok(Some(control));
        }
        Ok(None)
    }

    fn finish(self, result: Result<()>) -> Result<()> {
        #[cfg(all(unix, feature = "upgrade"))]
        if let Some(guard) = self.guard {
            return guard.finish(result);
        }
        result
    }
}

/// Pick a sensible default worker count. Workers spend most of their time
/// blocked on socket I/O — and, with on-demand ACME, a worker can block on a
/// full certificate issuance whose challenge validation needs *another* worker
/// to answer concurrently. So we don't size the pool to CPU count (a 1-core box
/// would deadlock that case); we apply a floor.
fn default_workers() -> usize {
    let cores = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    cores.max(8)
}
