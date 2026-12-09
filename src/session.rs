//! [`Session`] — the sans-I/O glue between a socket's byte stream and a response.
//!
//! A `Session` owns an HTTP protocol engine (HTTP/1.x, or HTTP/2 when the TLS
//! client negotiates `h2` via ALPN), an optional TLS transport, and the shared
//! [`Handler`]. Runtimes feed it the bytes that arrive on a socket and write
//! back the bytes it produces; the session decrypts, parses, invokes the
//! handler (with optional compression), serializes, and re-encrypts. It
//! performs no I/O itself.

use std::borrow::Cow;
use std::net::SocketAddr;
use std::sync::Arc;

use crate::error::Result;
use crate::handler::Handler;
use crate::proto::{ConnInfo, H1Conn, Limits, Request, Response, Waker};

#[cfg(feature = "compress")]
use crate::compress;
#[cfg(feature = "h2")]
use crate::h2::H2Conn;

/// The transport beneath the HTTP engine: either a plain byte passthrough or a
/// TLS layer.
enum Transport {
    Plain,
    #[cfg(feature = "tls")]
    Tls(Box<crate::tls::TlsStream>),
}

impl Transport {
    /// Turn received wire bytes into plaintext (decrypting under TLS). On a
    /// plain connection the bytes are returned borrowed — no copy; the engine
    /// copies them into its own input buffer.
    fn decrypt<'a>(&mut self, wire_in: &'a [u8]) -> Result<Cow<'a, [u8]>> {
        match self {
            Transport::Plain => Ok(Cow::Borrowed(wire_in)),
            #[cfg(feature = "tls")]
            Transport::Tls(stream) => {
                stream.feed(wire_in)?;
                Ok(Cow::Owned(stream.recv_all()?))
            }
        }
    }

    /// Turn application bytes into wire bytes (encrypting under TLS, and
    /// flushing any pending handshake records). Takes the buffer by value so a
    /// plain connection can hand it straight back without copying.
    fn encrypt(&mut self, app: Vec<u8>) -> Result<Vec<u8>> {
        match self {
            Transport::Plain => Ok(app),
            #[cfg(feature = "tls")]
            Transport::Tls(stream) => {
                stream.send(&app)?;
                stream.pop_all()
            }
        }
    }

    fn handshaking(&self) -> bool {
        match self {
            Transport::Plain => false,
            #[cfg(feature = "tls")]
            Transport::Tls(stream) => !stream.is_handshake_complete(),
        }
    }

    #[allow(unused)]
    fn alpn(&self) -> Option<Vec<u8>> {
        match self {
            Transport::Plain => None,
            #[cfg(feature = "tls")]
            Transport::Tls(stream) => stream.alpn_protocol(),
        }
    }

    /// Connection facts known to the transport (TLS parameters), on top of
    /// the given addresses.
    fn conn_info(&self, peer: Option<SocketAddr>, local: Option<SocketAddr>) -> ConnInfo {
        let info = ConnInfo::new().with_peer_addr(peer).with_local_addr(local);
        match self {
            Transport::Plain => info,
            #[cfg(feature = "tls")]
            Transport::Tls(stream) => info
                .with_secure(true)
                .with_tls_version(stream.protocol_version())
                .with_cipher_suite(stream.cipher_suite())
                .with_alpn(stream.alpn_protocol())
                .with_server_name(stream.server_name()),
        }
    }
}

/// The chosen application protocol engine for a connection.
enum Engine {
    H1(H1Conn),
    #[cfg(feature = "h2")]
    H2(Box<H2Conn>),
}

/// Shared, per-server settings a [`Session`] needs. Cheap to clone.
///
/// Non-exhaustive so settings can be added without a breaking change: build
/// one with [`SessionConfig::new`], then adjust its public fields.
#[derive(Clone)]
#[non_exhaustive]
pub struct SessionConfig {
    /// The request handler, shared across all connections.
    pub handler: Arc<dyn Handler>,
    /// HTTP parsing limits.
    pub limits: Limits,
    /// `Server` header value (or `None` to omit).
    pub server_name: Option<String>,
    /// `Strict-Transport-Security` header value to send on **secure**
    /// connections (e.g. `"max-age=31536000"`), or `None` to omit it. Never
    /// sent over plain HTTP, where HSTS is meaningless.
    pub hsts: Option<String>,
    /// `Alt-Svc` header value advertising alternative services such as HTTP/3
    /// (e.g. `r#"h3=":443"; ma=86400"#`), or `None` to omit it.
    pub alt_svc: Option<String>,
    /// Response compression options.
    #[cfg(feature = "compress")]
    pub compression: compress::Options,
    /// Lenient HTTP/1 request parsing (see [`H1Conn::set_lenient`]). Off by
    /// default.
    pub lenient_h1: bool,
}

impl SessionConfig {
    /// Build a config around a handler, with default limits and compression.
    pub fn new(handler: Arc<dyn Handler>) -> SessionConfig {
        SessionConfig {
            handler,
            limits: Limits::default(),
            server_name: Some(concat!("httpsd/", env!("CARGO_PKG_VERSION")).to_owned()),
            hsts: None,
            alt_svc: None,
            #[cfg(feature = "compress")]
            compression: compress::Options::default(),
            lenient_h1: false,
        }
    }
}

/// A single HTTP(S) connection in progress.
pub struct Session {
    /// `None` until the protocol is known (after the TLS handshake).
    engine: Option<Engine>,
    transport: Transport,
    cfg: SessionConfig,
    peer_addr: Option<SocketAddr>,
    local_addr: Option<SocketAddr>,
    /// Built on the first request (once TLS details are known), then shared by
    /// every request on the connection.
    conn_info: Option<Arc<ConnInfo>>,
    /// Fired when a stream body has new data; see [`Session::set_waker`].
    waker: Option<Waker>,
}

impl Session {
    /// Create a plaintext (HTTP/1.x) session.
    pub fn plain(cfg: SessionConfig) -> Session {
        let engine = Engine::H1(Self::new_h1(&cfg));
        Session {
            engine: Some(engine),
            transport: Transport::Plain,
            cfg,
            peer_addr: None,
            local_addr: None,
            conn_info: None,
            waker: None,
        }
    }

    /// Create a TLS (HTTPS) session wrapping an accepted
    /// [`TlsStream`](crate::tls::TlsStream). The protocol (HTTP/1.1 or HTTP/2)
    /// is chosen once ALPN is known.
    #[cfg(feature = "tls")]
    pub fn tls(cfg: SessionConfig, stream: crate::tls::TlsStream) -> Session {
        Session {
            engine: None,
            transport: Transport::Tls(Box::new(stream)),
            cfg,
            peer_addr: None,
            local_addr: None,
            conn_info: None,
            waker: None,
        }
    }

    /// Record the connection's peer and local socket addresses, reported to
    /// handlers through [`Request::conn`]. The bundled runtimes call this for
    /// every connection; a custom driver should call it right after creating
    /// the session.
    pub fn set_addrs(&mut self, peer: Option<SocketAddr>, local: Option<SocketAddr>) {
        self.peer_addr = peer;
        self.local_addr = local;
        self.conn_info = None;
    }

    /// Register a callback fired whenever a stream response body
    /// ([`Body::channel`](crate::Body::channel)) has new data or ends. It runs
    /// on the producer's thread, so it should only wake the driver (signal a
    /// condvar, a `mio::Waker`, a tokio `Notify`, …), which then calls
    /// [`to_send`](Self::to_send) and writes the result. Without a waker a
    /// driver must poll `to_send` while [`is_streaming`](Self::is_streaming)
    /// is true.
    pub fn set_waker(&mut self, waker: impl Fn() + Send + Sync + 'static) {
        self.waker = Some(Arc::new(waker));
    }

    /// Whether a response is streaming a body whose producer hasn't finished:
    /// more output may appear without any input from the peer. While this is
    /// true, [`to_send`](Self::to_send) returning nothing just means "not yet".
    pub fn is_streaming(&self) -> bool {
        match self.engine.as_ref() {
            Some(Engine::H1(conn)) => conn.is_streaming(),
            #[cfg(feature = "h2")]
            Some(Engine::H2(conn)) => conn.is_streaming(),
            None => false,
        }
    }

    /// The shared connection info, built on first use.
    fn conn_info(&mut self) -> Arc<ConnInfo> {
        if self.conn_info.is_none() {
            let info = self.transport.conn_info(self.peer_addr, self.local_addr);
            self.conn_info = Some(Arc::new(info));
        }
        Arc::clone(self.conn_info.as_ref().unwrap())
    }

    fn new_h1(cfg: &SessionConfig) -> H1Conn {
        let mut conn = H1Conn::new(cfg.limits);
        conn.set_server_name(cfg.server_name.clone());
        conn.set_lenient(cfg.lenient_h1);
        conn
    }

    /// Feed bytes received from the socket: decrypt, (lazily) select the
    /// protocol, parse requests, run the handler, and queue responses.
    pub fn received(&mut self, wire_in: &[u8]) -> Result<()> {
        let plaintext = self.transport.decrypt(wire_in)?;

        // Choose the engine once the handshake exposes the ALPN protocol.
        if self.engine.is_none() && !self.transport.handshaking() {
            self.select_engine();
        }

        if plaintext.is_empty() || self.engine.is_none() {
            return Ok(());
        }
        self.drive(plaintext.as_ref())
    }

    #[cfg(feature = "tls")]
    fn select_engine(&mut self) {
        #[cfg(feature = "h2")]
        if self.transport.alpn().as_deref() == Some(b"h2") {
            self.engine = Some(Engine::H2(Box::new(H2Conn::new(
                self.cfg.limits,
                self.cfg.server_name.clone(),
            ))));
            return;
        }
        self.engine = Some(Engine::H1(Self::new_h1(&self.cfg)));
    }

    #[cfg(not(feature = "tls"))]
    fn select_engine(&mut self) {
        self.engine = Some(Engine::H1(Self::new_h1(&self.cfg)));
    }

    fn drive(&mut self, plaintext: &[u8]) -> Result<()> {
        match self.engine.as_mut() {
            Some(Engine::H1(conn)) => conn.feed(plaintext),
            #[cfg(feature = "h2")]
            Some(Engine::H2(conn)) => conn.received(plaintext),
            None => return Ok(()),
        }
        self.serve_ready();
        Ok(())
    }

    /// Run the handler for every request the engine has ready.
    fn serve_ready(&mut self) {
        let secure = !matches!(self.transport, Transport::Plain);
        let info = self.conn_info();
        match self.engine.as_mut() {
            Some(Engine::H1(conn)) => {
                while let Ok(Some(mut req)) = conn.poll_request() {
                    req.set_conn_info(Arc::clone(&info));
                    let resp = Self::run_handler(&self.cfg, &req, secure, self.waker.as_ref());
                    conn.respond(resp);
                }
            }
            #[cfg(feature = "h2")]
            Some(Engine::H2(conn)) => {
                while let Some((sid, mut req)) = conn.poll_request() {
                    req.set_conn_info(Arc::clone(&info));
                    let resp = Self::run_handler(&self.cfg, &req, secure, self.waker.as_ref());
                    conn.respond(sid, resp);
                }
            }
            None => {}
        }
    }

    /// Run the handler, apply response compression, and (on secure transports)
    /// the HSTS header.
    fn run_handler(
        cfg: &SessionConfig,
        req: &Request,
        secure: bool,
        waker: Option<&Waker>,
    ) -> Response {
        let resp = cfg.handler.handle(req);
        #[cfg(feature = "compress")]
        let resp = compress::compress_response(req, resp, &cfg.compression);
        resp.body_ref().set_waker(waker);
        apply_edge_headers(cfg, resp, secure)
    }

    /// Produce the bytes to write to the socket: TLS handshake records and/or
    /// (encrypted) response data. May be empty.
    pub fn to_send(&mut self) -> Result<Vec<u8>> {
        let app = match self.engine.as_mut() {
            Some(Engine::H1(conn)) => {
                let mut out = conn.take_out();
                // HTTP/1 holds pipelined requests while a body is still being
                // sent; once it is done, serve any that are already buffered.
                if !conn.has_output() && !conn.awaiting_response() {
                    self.serve_ready();
                    if let Some(Engine::H1(conn)) = self.engine.as_mut() {
                        out.extend_from_slice(&conn.take_out());
                    }
                }
                out
            }
            #[cfg(feature = "h2")]
            Some(Engine::H2(conn)) => conn.take_out(),
            None => Vec::new(),
        };
        self.transport.encrypt(app)
    }

    /// Whether the engine still has output to produce — queued bytes or a
    /// response body (e.g. a file) being streamed in chunks. Drivers must keep
    /// calling [`to_send`](Self::to_send) while this is true before waiting for
    /// the next read or closing, so a body is flushed in full. (For a stream
    /// body that is waiting on its producer, `to_send` returns nothing; see
    /// [`is_streaming`](Self::is_streaming).)
    pub fn has_output(&self) -> bool {
        match self.engine.as_ref() {
            Some(Engine::H1(conn)) => conn.has_output(),
            #[cfg(feature = "h2")]
            Some(Engine::H2(conn)) => conn.has_output(),
            None => false,
        }
    }

    /// Whether the connection should be closed once pending output is written.
    pub fn wants_close(&self) -> bool {
        match self.engine.as_ref() {
            Some(Engine::H1(conn)) => conn.wants_close(),
            #[cfg(feature = "h2")]
            Some(Engine::H2(conn)) => conn.wants_close(),
            None => false,
        }
    }

    /// Whether the session is still completing the TLS handshake.
    pub fn handshaking(&self) -> bool {
        self.transport.handshaking()
    }
}

/// Live connection handover (seamless upgrades): capture a session between two
/// requests and rebuild it in another process.
///
/// The state is a versioned byte string, carried by the upgrade channel next
/// to the socket itself:
///
/// ```text
/// format u8 (= 1) ‖ engine u8 ‖ transport u8 ‖ [tls-state-length u32 ‖ tls-state]
///   ‖ engine state
/// engine 1 (HTTP/1): flags u8 (bit 0: `100 Continue` sent) ‖ input-length u32 ‖ input
/// engine 2 (HTTP/2, always over TLS): h2-state-length u32 ‖ h2-state
///   (the self-describing, versioned `H2Conn` handover blob)
/// transport: 0 plain, 1 TLS (then the purecrypto exported state follows)
/// ```
///
/// Trailing bytes are ignored, so later versions may append fields; an unknown
/// format, engine or transport makes the importer close the connection. HTTP/2
/// (engine 2) was added without a format bump: what HTTP/1 writes is
/// unchanged, and an older importer that predates it refuses engine 2 and
/// closes that connection — the client then reconnects, as after any idle
/// connection close.
#[cfg(all(
    unix,
    feature = "upgrade",
    any(feature = "rt-threadpool", feature = "rt-mio", feature = "rt-tokio")
))]
mod handover {
    use super::*;
    use crate::proto::H1Idle;
    use crate::upgrade::wire::{Cursor, SecretBuf, bad};

    const FORMAT: u8 = 1;
    const ENGINE_H1: u8 = 1;
    #[cfg(feature = "h2")]
    const ENGINE_H2: u8 = 2;
    const TRANSPORT_PLAIN: u8 = 0;
    const TRANSPORT_TLS: u8 = 1;
    const H1_INTERIM_SENT: u8 = 1;

    /// Most not-yet-consumed input a connection may carry along. A larger
    /// backlog (a big request body still arriving) waits until the request
    /// has been served.
    const MAX_CARRIED_INPUT: usize = 256 * 1024;

    /// The application protocol's exported state.
    pub(crate) enum EngineState {
        H1(H1Idle),
        /// An HTTP/2 connection, already decoded (and so validated) from its
        /// blob; it takes the importing server's configuration on import.
        #[cfg(feature = "h2")]
        H2(Box<H2Conn>),
    }

    impl std::fmt::Debug for EngineState {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            match self {
                EngineState::H1(idle) => f.debug_tuple("H1").field(idle).finish(),
                // The HPACK tables may hold credentials: never print them.
                #[cfg(feature = "h2")]
                EngineState::H2(_) => f.write_str("H2(..)"),
            }
        }
    }

    /// A decoded handover state; `tls` borrows the TLS secrets from the
    /// (wiped-on-drop) buffer it was decoded from.
    #[derive(Debug)]
    pub(crate) struct Imported<'a> {
        pub(crate) engine: EngineState,
        /// The purecrypto exported TLS state, or `None` on plain HTTP.
        pub(crate) tls: Option<&'a [u8]>,
    }

    impl Session {
        /// Capture this connection for a handover, if it is at a quiescent
        /// point: between requests (no response pending or being sent), the
        /// TLS layer (if any) established with nothing buffered, and not
        /// closing. `None` otherwise — keep serving and try again later. The
        /// returned buffer holds the TLS traffic secrets; it is wiped on drop.
        ///
        /// Exporting does not change the session: if the handover then fails
        /// it can go on serving. Once another process has taken it over, it
        /// must never be written to again.
        pub(crate) fn export_state(&self) -> Option<SecretBuf> {
            // The engine's part first: it decides whether this is a quiescent
            // point at all, and is cheaper to check than the TLS export.
            let (engine_tag, engine_state) = match self.engine.as_ref()? {
                Engine::H1(conn) => {
                    let h1 = conn.export_idle()?;
                    if h1.input.len() > MAX_CARRIED_INPUT {
                        return None;
                    }
                    let mut out = SecretBuf::with_capacity(1 + 4 + h1.input.len());
                    out.push(if h1.interim_sent { H1_INTERIM_SENT } else { 0 });
                    out.extend_from_slice(&(h1.input.len() as u32).to_be_bytes());
                    out.extend_from_slice(&h1.input);
                    (ENGINE_H1, out)
                }
                // Idle (no stream in any state), our SETTINGS acknowledged,
                // every frame taken by `to_send` and nothing unparsed: see
                // `H2Conn::is_quiescent`. A peer that never acknowledges our
                // SETTINGS never gets here and stays with this process.
                #[cfg(feature = "h2")]
                Engine::H2(conn) => {
                    let mut blob = conn.export_state().ok()?;
                    // The HPACK tables may hold cookies or credentials.
                    // (`export_state` caps the blob far below 4 GiB.)
                    let mut out = SecretBuf::with_capacity(4 + blob.len());
                    out.extend_from_slice(&(blob.len() as u32).to_be_bytes());
                    out.extend_from_slice(&blob);
                    crate::upgrade::wire::wipe(&mut blob);
                    (ENGINE_H2, out)
                }
            };
            #[cfg(feature = "tls")]
            let tls = match &self.transport {
                Transport::Plain => None,
                Transport::Tls(stream) => {
                    // An ACME TLS-ALPN-01 validation carries no HTTP; the
                    // challenge certificate would not exist on the other side.
                    if stream.alpn_protocol().as_deref() == Some(b"acme-tls/1") {
                        return None;
                    }
                    Some(stream.export().ok()?)
                }
            };
            #[cfg(feature = "tls")]
            let tls_bytes: Option<&[u8]> = tls.as_ref().map(|s| s.as_bytes());
            #[cfg(not(feature = "tls"))]
            let tls_bytes: Option<&[u8]> = None;

            let mut out = SecretBuf::with_capacity(
                3 + tls_bytes.map_or(0, |t| 4 + t.len()) + engine_state.len(),
            );
            out.extend_from_slice(&[FORMAT, engine_tag]);
            match tls_bytes {
                None => out.push(TRANSPORT_PLAIN),
                Some(t) => {
                    out.push(TRANSPORT_TLS);
                    out.extend_from_slice(&(t.len() as u32).to_be_bytes());
                    out.extend_from_slice(t);
                }
            }
            out.extend_from_slice(&engine_state);
            Some(out)
        }

        /// Decode a state produced by [`export_state`](Self::export_state)
        /// (possibly by another httpsd version).
        pub(crate) fn decode_state(state: &[u8]) -> Result<Imported<'_>> {
            let mut c = Cursor(state);
            if c.u8()? != FORMAT {
                return Err(bad("unsupported connection state format"));
            }
            let engine = c.u8()?;
            let tls = match c.u8()? {
                TRANSPORT_PLAIN => None,
                TRANSPORT_TLS => Some(c.bytes()?),
                _ => return Err(bad("unknown connection transport")),
            };
            let engine = match engine {
                ENGINE_H1 => {
                    let flags = c.u8()?;
                    let input = c.bytes()?.to_vec();
                    EngineState::H1(H1Idle {
                        input,
                        interim_sent: flags & H1_INTERIM_SENT != 0,
                    })
                }
                // Decoded with default settings; `import_engine` applies the
                // importing server's.
                // HTTP/2 is only ever negotiated over TLS.
                #[cfg(feature = "h2")]
                ENGINE_H2 if tls.is_some() => EngineState::H2(Box::new(H2Conn::import_state(
                    c.bytes()?,
                    Limits::default(),
                    None,
                )?)),
                _ => return Err(bad("unknown connection protocol")),
            };
            Ok(Imported { engine, tls })
        }

        /// Rebuild a plain-HTTP session from an imported engine state.
        pub(crate) fn import_plain(cfg: SessionConfig, engine: EngineState) -> Session {
            let mut session = Session::plain(cfg);
            session.import_engine(engine);
            session
        }

        /// Rebuild a TLS session from an imported engine state and the TLS
        /// stream rebuilt from the same state (see
        /// [`TlsAcceptor::import`](crate::tls::TlsAcceptor::import)).
        #[cfg(feature = "tls")]
        pub(crate) fn import_tls(
            cfg: SessionConfig,
            stream: crate::tls::TlsStream,
            engine: EngineState,
        ) -> Session {
            let mut session = Session::tls(cfg, stream);
            session.import_engine(engine);
            session
        }

        fn import_engine(&mut self, engine: EngineState) {
            match engine {
                EngineState::H1(idle) => {
                    let mut conn = Session::new_h1(&self.cfg);
                    conn.import_idle(idle);
                    self.engine = Some(Engine::H1(conn));
                }
                #[cfg(feature = "h2")]
                EngineState::H2(mut conn) => {
                    conn.adopt_config(self.cfg.limits, self.cfg.server_name.clone());
                    self.engine = Some(Engine::H2(conn));
                }
            }
        }

        /// Serve whatever complete requests an imported session already holds
        /// (carried, pipelined input). Call once the driver has set the
        /// addresses and waker, then flush [`to_send`](Self::to_send).
        pub(crate) fn resume(&mut self) {
            self.serve_ready();
        }
    }
}

/// Add the configured edge headers: `Strict-Transport-Security` (secure
/// connections only — clients ignore HSTS over plain HTTP) and `Alt-Svc`
/// (e.g. advertising HTTP/3). Shared with the HTTP/3 engine (always secure).
pub(crate) fn apply_edge_headers(
    cfg: &SessionConfig,
    mut resp: Response,
    secure: bool,
) -> Response {
    let h = resp.headers_mut();
    if secure && let Some(value) = &cfg.hsts {
        h.set_if_absent("Strict-Transport-Security", value.clone());
    }
    if let Some(value) = &cfg.alt_svc {
        h.set_if_absent("Alt-Svc", value.clone());
    }
    resp
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::StatusCode;

    fn cfg() -> SessionConfig {
        let mut c = SessionConfig::new(Arc::new(|_: &Request| Response::status(StatusCode::OK)));
        c.hsts = Some("max-age=31536000".into());
        c
    }

    #[test]
    fn hsts_added_only_on_secure() {
        let secure = apply_edge_headers(&cfg(), Response::status(StatusCode::OK), true);
        assert_eq!(
            secure.headers().get("strict-transport-security"),
            Some("max-age=31536000")
        );
        let plain = apply_edge_headers(&cfg(), Response::status(StatusCode::OK), false);
        assert!(plain.headers().get("strict-transport-security").is_none());
    }

    #[test]
    fn hsts_absent_when_unset() {
        let c = SessionConfig::new(Arc::new(|_: &Request| Response::status(StatusCode::OK)));
        let r = apply_edge_headers(&c, Response::status(StatusCode::OK), true);
        assert!(r.headers().get("strict-transport-security").is_none());
    }
}

#[cfg(all(
    test,
    unix,
    feature = "upgrade",
    any(feature = "rt-threadpool", feature = "rt-mio", feature = "rt-tokio")
))]
mod handover_tests {
    use super::*;

    /// A config whose handler echoes the request path and a `tag`, so a test
    /// can tell which "process" answered.
    fn echo(tag: &'static str) -> SessionConfig {
        SessionConfig::new(Arc::new(move |req: &Request| {
            Response::text(format!("{tag}:{}", req.path()))
        }))
    }

    fn text(bytes: &[u8]) -> String {
        String::from_utf8_lossy(bytes).into_owned()
    }

    #[test]
    fn plain_session_moves_with_its_pipelined_input() {
        let mut old = Session::plain(echo("old"));
        old.received(b"GET /a HTTP/1.1\r\nHost: x\r\n\r\nGET /b HTTP/1.1\r\nHo")
            .unwrap();
        // A response is queued: not quiescent yet.
        assert!(old.export_state().is_none());
        assert!(text(&old.to_send().unwrap()).ends_with("old:/a"));
        let state = old.export_state().expect("idle between requests");

        let imported = Session::decode_state(&state).unwrap();
        assert!(imported.tls.is_none());
        let mut new = Session::import_plain(echo("new"), imported.engine);
        new.resume();
        assert!(new.to_send().unwrap().is_empty(), "/b is still partial");
        new.received(b"st: x\r\n\r\n").unwrap();
        assert!(text(&new.to_send().unwrap()).ends_with("new:/b"));
    }

    #[test]
    #[cfg_attr(not(feature = "h2"), allow(irrefutable_let_patterns))]
    fn carried_complete_request_is_served_on_resume() {
        let mut old = Session::plain(echo("old"));
        old.received(b"GET /a HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
        let _ = old.to_send().unwrap();
        // Simulate a request that arrived complete but was not parsed yet.
        let state = old.export_state().unwrap();
        let handover::EngineState::H1(mut idle) = Session::decode_state(&state).unwrap().engine
        else {
            panic!("an HTTP/1 session exports an HTTP/1 state");
        };
        idle.input = b"GET /c HTTP/1.1\r\nHost: x\r\n\r\n".to_vec();
        let mut new = Session::import_plain(echo("new"), handover::EngineState::H1(idle));
        new.resume();
        assert!(text(&new.to_send().unwrap()).ends_with("new:/c"));
    }

    #[test]
    fn closing_sessions_are_not_exported() {
        let mut s = Session::plain(echo("old"));
        s.received(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            .unwrap();
        let _ = s.to_send().unwrap();
        assert!(s.export_state().is_none(), "closing");
    }

    #[test]
    fn malformed_states_are_refused() {
        let mut s = Session::plain(echo("old"));
        let state = s.export_state().unwrap();
        for cut in 0..state.len() {
            assert!(Session::decode_state(&state[..cut]).is_err(), "cut {cut}");
        }
        let mut bad = state.to_vec();
        bad[0] = 99; // unknown format
        assert!(Session::decode_state(&bad).is_err());
        let mut bad = state.to_vec();
        bad[1] = 3; // an unknown protocol
        assert!(Session::decode_state(&bad).is_err());
        bad[1] = 2; // HTTP/2, but the rest is an HTTP/1 state
        assert!(Session::decode_state(&bad).is_err());
        s.received(b"GET").unwrap();
        // Trailing fields from a newer exporter are ignored.
        let mut longer = s.export_state().unwrap().to_vec();
        longer.extend_from_slice(b"future");
        assert!(Session::decode_state(&longer).is_ok());
    }

    #[cfg(feature = "tls")]
    #[test]
    fn tls_session_moves_mid_connection() {
        use crate::tls::TlsAcceptor;
        use purecrypto::rng::OsRng;
        use purecrypto::tls::{Config, Connection};

        let acceptor = TlsAcceptor::self_signed(&["localhost"]).unwrap();
        let mut old = Session::tls(echo("old"), acceptor.accept().unwrap());
        let client_cfg = Config::builder()
            .rng(Arc::new(OsRng))
            .tls_only()
            .verify_certificates(false)
            .server_name("localhost")
            .alpn(vec![b"http/1.1".to_vec()])
            .build();
        let mut client = Connection::client(&client_cfg).unwrap();
        for _ in 0..32 {
            let to_server = client.pop().unwrap_or_default();
            if !to_server.is_empty() {
                old.received(&to_server).unwrap();
            }
            let to_client = old.to_send().unwrap();
            if !to_client.is_empty() {
                client.feed(&to_client).unwrap();
            }
            if client.is_handshake_complete() && !old.handshaking() {
                break;
            }
        }
        assert!(client.is_handshake_complete());
        let mut exchange = |server: &mut Session, req: &[u8]| -> String {
            client.send(req).unwrap();
            let wire = client.pop().unwrap();
            server.received(&wire).unwrap();
            client.feed(&server.to_send().unwrap()).unwrap();
            let mut out = Vec::new();
            loop {
                let chunk = client.recv().unwrap_or_default();
                if chunk.is_empty() {
                    break;
                }
                out.extend_from_slice(&chunk);
            }
            text(&out)
        };
        assert!(exchange(&mut old, b"GET /1 HTTP/1.1\r\nHost: x\r\n\r\n").ends_with("old:/1"));

        let state = old.export_state().expect("TLS session idle");
        drop(old);
        let imported = Session::decode_state(&state).unwrap();
        let tls = acceptor.import(imported.tls.expect("TLS state")).unwrap();
        let mut new = Session::import_tls(echo("new"), tls, imported.engine);
        new.resume();
        // The client keeps using the same TLS connection, unaware.
        for path in ["/2", "/3"] {
            let req = format!("GET {path} HTTP/1.1\r\nHost: x\r\n\r\n");
            let resp = exchange(&mut new, req.as_bytes());
            assert!(resp.ends_with(&format!("new:{path}")), "{resp}");
            assert!(new.conn_info().is_secure());
        }
    }

    #[cfg(feature = "tls")]
    #[test]
    fn tls_session_with_a_partial_record_waits() {
        use crate::tls::TlsAcceptor;
        use purecrypto::rng::OsRng;
        use purecrypto::tls::{Config, Connection};

        let acceptor = TlsAcceptor::self_signed(&["localhost"]).unwrap();
        let mut server = Session::tls(echo("s"), acceptor.accept().unwrap());
        // Mid-handshake: no engine yet.
        assert!(server.export_state().is_none());
        let client_cfg = Config::builder()
            .rng(Arc::new(OsRng))
            .tls_only()
            .verify_certificates(false)
            .server_name("localhost")
            .build();
        let mut client = Connection::client(&client_cfg).unwrap();
        for _ in 0..32 {
            let to_server = client.pop().unwrap_or_default();
            if !to_server.is_empty() {
                server.received(&to_server).unwrap();
            }
            let to_client = server.to_send().unwrap();
            if !to_client.is_empty() {
                client.feed(&to_client).unwrap();
            }
            if client.is_handshake_complete() && !server.handshaking() {
                break;
            }
        }
        // A request record cut in half: the TLS layer holds a partial record.
        client.send(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
        let wire = client.pop().unwrap();
        server.received(&wire[..wire.len() / 2]).unwrap();
        assert!(server.export_state().is_none());
        server.received(&wire[wire.len() / 2..]).unwrap();
        let _ = server.to_send().unwrap();
        assert!(server.export_state().is_some());
    }

    /// An ACME TLS-ALPN-01 validation connection (`acme-tls/1`) is never
    /// handed over, even when it is otherwise idle: its challenge certificate
    /// only exists in this process.
    #[cfg(feature = "acme")]
    #[test]
    fn acme_tls_alpn_sessions_are_not_exported() {
        use crate::tls::TlsAcceptor;
        use purecrypto::rng::OsRng;
        use purecrypto::tls::{Config, Connection};

        let acceptor = TlsAcceptor::acme_challenge("localhost", &[7; 32]).unwrap();
        let mut server = Session::tls(echo("s"), acceptor.accept().unwrap());
        let client_cfg = Config::builder()
            .rng(Arc::new(OsRng))
            .tls_only()
            .verify_certificates(false)
            .server_name("localhost")
            .alpn(vec![b"acme-tls/1".to_vec()])
            .build();
        let mut client = Connection::client(&client_cfg).unwrap();
        for _ in 0..32 {
            let to_server = client.pop().unwrap_or_default();
            if !to_server.is_empty() {
                server.received(&to_server).unwrap();
            }
            let to_client = server.to_send().unwrap();
            if !to_client.is_empty() {
                client.feed(&to_client).unwrap();
            }
            if client.is_handshake_complete() && !server.handshaking() {
                break;
            }
        }
        assert!(client.is_handshake_complete());
        assert_eq!(client.alpn_selected(), Some(&b"acme-tls/1"[..]));
        // Established, nothing buffered, an (idle) engine selected: anything
        // else would be exported at this point.
        let _ = server.to_send().unwrap();
        assert!(server.engine.is_some());
        assert!(server.export_state().is_none());
    }

    /// A tiny HTTP/2-over-TLS client driving sessions in memory.
    #[cfg(feature = "h2")]
    struct H2Client {
        tls: purecrypto::tls::Connection,
        enc: compcol::hpack::HpackEncoder,
        dec: compcol::hpack::HpackDecoder,
    }

    /// A frame: (type, flags, stream id, payload).
    #[cfg(feature = "h2")]
    type Frame = (u8, u8, u32, Vec<u8>);

    #[cfg(feature = "h2")]
    impl H2Client {
        fn frame(ty: u8, flags: u8, sid: u32, payload: &[u8]) -> Vec<u8> {
            let mut f = (payload.len() as u32).to_be_bytes()[1..].to_vec();
            f.extend_from_slice(&[ty, flags]);
            f.extend_from_slice(&sid.to_be_bytes());
            f.extend_from_slice(payload);
            f
        }

        /// Handshake with `server` (ALPN h2), then send the preface and our
        /// SETTINGS; the server's SETTINGS are left unacknowledged.
        fn connect(server: &mut Session) -> H2Client {
            use purecrypto::rng::OsRng;
            use purecrypto::tls::{Config, Connection};
            let cfg = Config::builder()
                .rng(Arc::new(OsRng))
                .tls_only()
                .verify_certificates(false)
                .server_name("localhost")
                .alpn(vec![b"h2".to_vec()])
                .build();
            let mut tls = Connection::client(&cfg).unwrap();
            for _ in 0..32 {
                let to_server = tls.pop().unwrap_or_default();
                if !to_server.is_empty() {
                    server.received(&to_server).unwrap();
                }
                let to_client = server.to_send().unwrap();
                if !to_client.is_empty() {
                    tls.feed(&to_client).unwrap();
                }
                if tls.is_handshake_complete() && !server.handshaking() {
                    break;
                }
            }
            let mut c = H2Client {
                tls,
                enc: compcol::hpack::HpackEncoder::new(),
                dec: compcol::hpack::HpackDecoder::default(),
            };
            let mut hello = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
            hello.extend(Self::frame(4, 0, 0, &[]));
            let frames = c.exchange(server, &hello);
            // The server's SETTINGS (not an ACK) came back.
            assert!(frames.iter().any(|f| f.0 == 4 && f.1 & 1 == 0));
            c
        }

        /// Send `wire`, return the frames the server answered with.
        fn exchange(&mut self, server: &mut Session, wire: &[u8]) -> Vec<Frame> {
            self.tls.send(wire).unwrap();
            server.received(&self.tls.pop().unwrap()).unwrap();
            self.tls.feed(&server.to_send().unwrap()).unwrap();
            let mut plain = Vec::new();
            loop {
                let chunk = self.tls.recv().unwrap_or_default();
                if chunk.is_empty() {
                    break;
                }
                plain.extend_from_slice(&chunk);
            }
            let mut frames = Vec::new();
            let mut rest = &plain[..];
            while rest.len() >= 9 {
                let len = u32::from_be_bytes([0, rest[0], rest[1], rest[2]]) as usize;
                let sid = u32::from_be_bytes(rest[5..9].try_into().unwrap()) & 0x7fff_ffff;
                frames.push((rest[3], rest[4], sid, rest[9..9 + len].to_vec()));
                rest = &rest[9 + len..];
            }
            frames
        }

        /// Acknowledge the server's SETTINGS.
        fn ack_settings(&mut self, server: &mut Session) {
            assert!(self.exchange(server, &Self::frame(4, 1, 0, &[])).is_empty());
        }

        /// A GET on stream `sid` with a custom header the encoder indexes;
        /// returns the response's `x-resp` header and body.
        fn get(&mut self, server: &mut Session, sid: u32, path: &str) -> (String, String) {
            use compcol::hpack::HeaderField;
            let block = self.enc.encode(&[
                HeaderField::new(b":method", b"GET"),
                HeaderField::new(b":scheme", b"https"),
                HeaderField::new(b":authority", b"localhost"),
                HeaderField::new(b":path", path.as_bytes()),
                HeaderField::new(b"x-client", b"client-token-abc"),
            ]);
            // HEADERS with END_STREAM | END_HEADERS.
            let frames = self.exchange(server, &Self::frame(1, 0x5, sid, &block));
            let (mut x_resp, mut body) = (String::new(), Vec::new());
            for (ty, _, s, payload) in frames {
                assert_eq!(s, sid);
                match ty {
                    1 => {
                        for f in self.dec.decode(&payload).unwrap() {
                            if f.name == b"x-resp" {
                                x_resp = text(&f.value);
                            }
                        }
                    }
                    0 => body.extend_from_slice(&payload),
                    other => panic!("unexpected frame type {other}"),
                }
            }
            (x_resp, text(&body))
        }
    }

    /// Echo the request's path and its `x-client` header, with a repeated
    /// response header so both HPACK dynamic tables fill up.
    #[cfg(feature = "h2")]
    fn h2_echo(tag: &'static str) -> SessionConfig {
        SessionConfig::new(Arc::new(move |req: &Request| {
            let client = req.headers().get("x-client").unwrap_or("-").to_owned();
            Response::text(format!("{tag}:{}:{client}", req.path()))
                .header("x-resp", "server-token-xyz")
        }))
    }

    #[cfg(feature = "h2")]
    #[test]
    fn h2_session_moves_with_its_hpack_state() {
        use crate::tls::TlsAcceptor;

        let acceptor = TlsAcceptor::self_signed(&["localhost"]).unwrap();
        let mut old = Session::tls(h2_echo("old"), acceptor.accept().unwrap());
        let mut client = H2Client::connect(&mut old);
        // Our SETTINGS are not acknowledged yet: not a quiescent point.
        assert!(old.export_state().is_none());
        client.ack_settings(&mut old);
        for sid in [1, 3] {
            let (x, body) = client.get(&mut old, sid, "/a");
            assert_eq!(x, "server-token-xyz");
            assert_eq!(body, "old:/a:client-token-abc");
        }

        let state = old.export_state().expect("idle h2 session");
        assert_eq!(state[1], 2, "engine tag: HTTP/2");
        drop(old);
        let imported = Session::decode_state(&state).unwrap();
        assert!(format!("{imported:?}").contains("H2(..)"));
        let tls = acceptor.import(imported.tls.expect("TLS state")).unwrap();
        let mut new = Session::import_tls(h2_echo("new"), tls, imported.engine);
        new.resume();
        assert!(new.to_send().unwrap().is_empty());
        // Same TLS connection, same HPACK contexts: the request's custom
        // header is a dynamic-table reference only the old process saw added,
        // and the response's likewise for the client.
        for (sid, path) in [(5, "/b"), (7, "/c")] {
            let (x, body) = client.get(&mut new, sid, path);
            assert_eq!(x, "server-token-xyz");
            assert_eq!(body, format!("new:{path}:client-token-abc"));
        }
        // And the moved session can move again.
        assert!(new.export_state().is_some());

        // A truncated HTTP/2 state is refused when decoded.
        assert!(Session::decode_state(&state[..state.len() - 3]).is_err());
    }
}
