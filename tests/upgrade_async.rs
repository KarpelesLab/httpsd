//! End-to-end live connection handover on the event-loop runtimes (mio, tokio
//! multi-thread and current-thread), and across runtimes: real processes
//! handing listening sockets and open connections over while clients keep
//! using them.
//!
//! The test binary doubles as the server processes: when `HTTPSD_TEST_ROLE` is
//! set, the `role_entry` test turns into the requested server role (on the
//! runtime named by `HTTPSD_TEST_RT`) instead of being a no-op. The parent test
//! drives it as a client.
#![cfg(all(
    unix,
    feature = "upgrade",
    feature = "rt-mio",
    feature = "rt-tokio",
    feature = "rt-threadpool",
    feature = "tls"
))]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use httpsd::upgrade::Upgrade;
use httpsd::{Request, Response, Server};

const ROLE: &str = "HTTPSD_TEST_ROLE";
const PORT: &str = "HTTPSD_TEST_PORT";
/// `1` makes a child server role serve HTTPS.
const TLS: &str = "HTTPSD_TEST_TLS";
/// The runtime a child server role runs on (see [`Rt`]).
const RT: &str = "HTTPSD_TEST_RT";
/// Exec mode: the runtime the new image runs on.
const NEXT_RT: &str = "HTTPSD_TEST_NEXT_RT";
/// Chunks (100 ms apart) of the `/slow` streaming response.
const SLOW_CHUNKS: usize = 20;
/// A child process that outlives its test (a failed assertion before `/quit`)
/// exits on its own after this long.
const CHILD_WATCHDOG: Duration = Duration::from_secs(120);

/// The runtime a server runs on.
#[derive(Clone, Copy, Debug)]
enum Rt {
    ThreadPool,
    Mio,
    TokioMulti,
    TokioCurrent,
}

impl Rt {
    fn name(self) -> &'static str {
        match self {
            Rt::ThreadPool => "threadpool",
            Rt::Mio => "mio",
            Rt::TokioMulti => "tokio-mt",
            Rt::TokioCurrent => "tokio-ct",
        }
    }

    fn parse(name: &str) -> Rt {
        match name {
            "threadpool" => Rt::ThreadPool,
            "mio" => Rt::Mio,
            "tokio-mt" => Rt::TokioMulti,
            "tokio-ct" => Rt::TokioCurrent,
            other => panic!("unknown runtime {other}"),
        }
    }

    fn run(self, server: Server) -> httpsd::Result<()> {
        match self {
            Rt::ThreadPool => server.workers(4).run(),
            Rt::Mio => server.run_mio(),
            Rt::TokioMulti => tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .unwrap()
                .block_on(server.run_tokio()),
            Rt::TokioCurrent => tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(server.run_tokio()),
        }
    }
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Arguments that make a re-run of this test binary execute only `role_entry`.
fn role_args() -> [&'static str; 4] {
    ["--exact", "role_entry", "--nocapture", "--test-threads=1"]
}

/// One request on a fresh connection; returns the response body.
fn get(addr: SocketAddr, path: &str) -> std::io::Result<String> {
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(5))?;
    s.set_read_timeout(Some(Duration::from_secs(10)))?;
    write!(
        s,
        "GET {path} HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n"
    )?;
    let mut raw = Vec::new();
    s.read_to_end(&mut raw)?;
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| std::io::Error::other(format!("malformed response: {text:?}")))?;
    if !head.starts_with("HTTP/1.1 200") {
        return Err(std::io::Error::other(format!("unexpected status: {head}")));
    }
    Ok(body.to_owned())
}

/// One request on a fresh connection, over TLS if `tls`; returns the body.
fn fetch(addr: SocketAddr, path: &str, tls: bool) -> std::io::Result<String> {
    if tls {
        KeepAlive::connect(addr, true)?.request(path)
    } else {
        get(addr, path)
    }
}

/// Wait until the server answers (initial startup only). `alive` reports
/// whether the server is still starting; `false` (e.g. its bind failed) makes
/// this return `false` at once.
fn wait_up_or_dead(addr: SocketAddr, tls: bool, mut alive: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + Duration::from_secs(20);
    while fetch(addr, "/", tls).is_err() {
        if !alive() {
            return false;
        }
        assert!(Instant::now() < deadline, "server never came up");
        std::thread::sleep(Duration::from_millis(20));
    }
    true
}

/// Start an in-process server with `start(port)` on a free port and wait for it.
/// Other tests' clients use ephemeral ports too, so a just-freed port can be
/// taken before the server binds it: retry on another port when that happens.
fn start_local<T: Send + 'static>(
    tls: bool,
    start: impl Fn(u16) -> std::thread::JoinHandle<T>,
) -> (u16, std::thread::JoinHandle<T>) {
    loop {
        let port = free_port();
        let handle = start(port);
        if wait_up_or_dead(([127, 0, 0, 1], port).into(), tls, || !handle.is_finished()) {
            return (port, handle);
        }
    }
}

/// Start the old exec-mode server process on `rt` (TLS if `tls`) on a free
/// port, as in [`start_local`]; it execs into a server on `next`.
fn start_exec_old(rt: Rt, next: Rt, tls: bool) -> (u16, std::process::Child) {
    loop {
        let port = free_port();
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(role_args())
            .env(ROLE, "exec-old")
            .env(PORT, port.to_string())
            .env(TLS, if tls { "1" } else { "" })
            .env(RT, rt.name())
            .env(NEXT_RT, next.name())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        if wait_up_or_dead(([127, 0, 0, 1], port).into(), tls, || {
            child.try_wait().unwrap().is_none()
        }) {
            return (port, child);
        }
    }
}

/// A server on `rt` answering `<generation>:<pid>` (over TLS if `tls`, with a
/// fresh self-signed certificate: each process has its own), `/quit` exits
/// the process, `/exec` (old exec-mode role) triggers an in-place handover
/// to a server on the `NEXT_RT` runtime, and `/slow` streams a chunked body
/// over ~2 s, ending with `<generation>:<pid>`.
fn serve(
    generation: &'static str,
    port: u16,
    upgrade: Upgrade,
    tls: bool,
    rt: Rt,
) -> httpsd::Result<()> {
    let u = upgrade.clone();
    let server = Server::bind(("127.0.0.1", port))?;
    let server = if tls {
        server.tls(httpsd::tls::TlsAcceptor::self_signed(&["localhost"])?)
    } else {
        server
    };
    let server = server
        .handler(move |req: &Request| match req.path() {
            "/slow" => {
                let (tx, body) = httpsd::Body::channel();
                std::thread::spawn(move || {
                    for i in 0..SLOW_CHUNKS {
                        std::thread::sleep(Duration::from_millis(100));
                        if tx.send(format!("chunk{i}\n")).is_err() {
                            return;
                        }
                    }
                    let _ = tx.send(format!("{generation}:{}", std::process::id()));
                    tx.finish();
                });
                Response::new(httpsd::StatusCode::OK).body(body)
            }
            "/quit" => {
                std::thread::spawn(|| {
                    std::thread::sleep(Duration::from_millis(50));
                    std::process::exit(0);
                });
                Response::text("bye")
            }
            "/exec" => {
                let u = u.clone();
                std::thread::spawn(move || {
                    std::thread::sleep(Duration::from_millis(50));
                    let exe = std::env::current_exe().unwrap();
                    let next = std::env::var(NEXT_RT).unwrap();
                    let err = u.exec_with(|env| {
                        use std::os::unix::process::CommandExt;
                        Command::new(exe)
                            .args(role_args())
                            .env(ROLE, "exec-new")
                            .env(RT, next)
                            .envs(env)
                            .exec()
                    });
                    eprintln!("exec handover failed: {err}");
                    std::process::exit(3);
                });
                Response::text("execing")
            }
            _ => Response::text(format!("{generation}:{}", std::process::id())),
        })
        .upgrade(upgrade);
    rt.run(server)
}

/// Not a test of its own: the body of the child server processes.
#[test]
fn role_entry() {
    let Ok(role) = std::env::var(ROLE) else {
        return;
    };
    std::thread::spawn(|| {
        std::thread::sleep(CHILD_WATCHDOG);
        std::process::exit(4);
    });
    let port: u16 = std::env::var(PORT).unwrap().parse().unwrap();
    let rt = Rt::parse(&std::env::var(RT).unwrap());
    let upgrade = Upgrade::from_env().unwrap();
    let generation = match role.as_str() {
        "spawn-new" | "exec-new" => {
            assert!(upgrade.is_upgraded(), "{role} must inherit the socket");
            "gen2"
        }
        "exec-old" => "gen1",
        other => panic!("unknown role {other}"),
    };
    let generation: &'static str = Box::leak(generation.to_owned().into_boxed_str());
    let tls = std::env::var(TLS).is_ok_and(|v| v == "1");
    serve(generation, port, upgrade, tls, rt).unwrap();
    // A handed-over (spawn) server returns once drained; keep the process from
    // reporting success to nobody.
    std::process::exit(0);
}

/// Hammer `addr` with fresh connections until `stop`; record every outcome.
fn client_loop(
    addr: SocketAddr,
    tls: bool,
    stop: Arc<AtomicBool>,
) -> std::thread::JoinHandle<(Vec<String>, Vec<String>)> {
    std::thread::spawn(move || {
        let mut ok = Vec::new();
        let mut errors = Vec::new();
        while !stop.load(Ordering::SeqCst) {
            match fetch(addr, "/", tls) {
                Ok(body) => ok.push(body),
                Err(e) => errors.push(e.to_string()),
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        (ok, errors)
    })
}

fn wait_for_generation(addr: SocketAddr, tls: bool, generation: &str) {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if let Ok(body) = fetch(addr, "/", tls)
            && body.starts_with(generation)
        {
            return;
        }
        assert!(Instant::now() < deadline, "{generation} never took over");
        std::thread::sleep(Duration::from_millis(20));
    }
}

// --- persistent client connections --------------------------------------------

/// A persistent HTTP/1.1 client connection, plain or TLS (purecrypto client
/// that trusts any certificate: test only).
struct KeepAlive {
    sock: TcpStream,
    tls: Option<purecrypto::tls::Connection>,
    /// Received plaintext not yet consumed.
    buf: Vec<u8>,
}

fn tls_err(e: purecrypto::tls::Error) -> std::io::Error {
    std::io::Error::other(format!("tls: {e:?}"))
}

impl KeepAlive {
    fn connect(addr: SocketAddr, tls: bool) -> std::io::Result<KeepAlive> {
        let sock = TcpStream::connect_timeout(&addr, Duration::from_secs(5))?;
        sock.set_read_timeout(Some(Duration::from_secs(20)))?;
        let mut conn = KeepAlive {
            sock,
            tls: None,
            buf: Vec::new(),
        };
        if tls {
            conn.handshake()?;
        }
        Ok(conn)
    }

    fn handshake(&mut self) -> std::io::Result<()> {
        use purecrypto::rng::OsRng;
        use purecrypto::tls::{Config, Connection};
        let cfg = Config::builder()
            .rng(Arc::new(OsRng))
            .tls_only()
            .verify_certificates(false)
            .server_name("localhost")
            .alpn(vec![b"http/1.1".to_vec()])
            .build();
        let mut tls = Connection::client(&cfg).map_err(tls_err)?;
        let mut tmp = [0u8; 16 * 1024];
        loop {
            let out = tls.pop().map_err(tls_err)?;
            if !out.is_empty() {
                self.sock.write_all(&out)?;
            }
            if tls.is_handshake_complete() {
                break;
            }
            let n = self.sock.read(&mut tmp)?;
            if n == 0 {
                return Err(std::io::Error::other("closed during the TLS handshake"));
            }
            feed_all(&mut tls, &tmp[..n])?;
        }
        self.tls = Some(tls);
        Ok(())
    }

    fn send(&mut self, data: &[u8]) -> std::io::Result<()> {
        if let Some(tls) = &mut self.tls {
            tls.send(data).map_err(tls_err)?;
            let out = tls.pop().map_err(tls_err)?;
            return self.sock.write_all(&out);
        }
        self.sock.write_all(data)
    }

    /// Read more plaintext into `buf`; an error at end of stream.
    fn read_more(&mut self) -> std::io::Result<()> {
        let mut tmp = [0u8; 16 * 1024];
        let n = self.sock.read(&mut tmp)?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "connection closed",
            ));
        }
        if let Some(tls) = &mut self.tls {
            feed_all(tls, &tmp[..n])?;
            loop {
                let chunk = tls.recv().map_err(tls_err)?;
                if chunk.is_empty() {
                    break;
                }
                self.buf.extend_from_slice(&chunk);
            }
            return Ok(());
        }
        self.buf.extend_from_slice(&tmp[..n]);
        Ok(())
    }

    /// Consume `n` bytes of `buf` once that many are available.
    fn take(&mut self, n: usize) -> std::io::Result<Vec<u8>> {
        while self.buf.len() < n {
            self.read_more()?;
        }
        Ok(self.buf.drain(..n).collect())
    }

    /// Consume up to and including `delim`.
    fn take_until(&mut self, delim: &[u8]) -> std::io::Result<Vec<u8>> {
        loop {
            if let Some(p) = self.buf.windows(delim.len()).position(|w| w == delim) {
                return self.take(p + delim.len());
            }
            self.read_more()?;
        }
    }

    /// Read a response head; fails unless it is a `200`.
    fn read_head(&mut self) -> std::io::Result<String> {
        let head = String::from_utf8_lossy(&self.take_until(b"\r\n\r\n")?).into_owned();
        if !head.starts_with("HTTP/1.1 200") {
            return Err(std::io::Error::other(format!("unexpected status: {head}")));
        }
        Ok(head)
    }

    /// Read the body framed by `head` (Content-Length or chunked).
    fn read_body(&mut self, head: &str) -> std::io::Result<String> {
        let lower = head.to_ascii_lowercase();
        let mut body = Vec::new();
        if lower.contains("transfer-encoding: chunked") {
            loop {
                let line = self.take_until(b"\r\n")?;
                let size = std::str::from_utf8(&line)
                    .ok()
                    .and_then(|l| usize::from_str_radix(l.trim(), 16).ok())
                    .ok_or_else(|| std::io::Error::other("bad chunk size"))?;
                let chunk = self.take(size + 2)?;
                body.extend_from_slice(&chunk[..size]);
                if size == 0 {
                    break;
                }
            }
        } else {
            let len = lower
                .lines()
                .find_map(|l| l.strip_prefix("content-length:"))
                .and_then(|v| v.trim().parse().ok())
                .ok_or_else(|| std::io::Error::other("no content-length"))?;
            body = self.take(len)?;
        }
        Ok(String::from_utf8_lossy(&body).into_owned())
    }

    /// One keep-alive request; returns the body.
    fn request(&mut self, path: &str) -> std::io::Result<String> {
        self.send(format!("GET {path} HTTP/1.1\r\nHost: t\r\n\r\n").as_bytes())?;
        let head = self.read_head()?;
        self.read_body(&head)
    }
}

fn feed_all(tls: &mut purecrypto::tls::Connection, mut data: &[u8]) -> std::io::Result<()> {
    while !data.is_empty() {
        let n = tls.feed(data).map_err(tls_err)?;
        if n == 0 {
            break;
        }
        data = &data[n..];
    }
    Ok(())
}

/// The body `/slow` ends with, for `generation` served by `pid`.
fn slow_body(generation: &str, pid: u32) -> String {
    let mut s: String = (0..SLOW_CHUNKS).map(|i| format!("chunk{i}\n")).collect();
    s.push_str(&format!("{generation}:{pid}"));
    s
}

fn assert_no_refusal(ok: &[String], errors: &[String]) {
    assert!(
        errors.is_empty(),
        "connections failed during handover: {errors:?}"
    );
    assert!(ok.iter().any(|b| b.starts_with("gen1")), "{ok:?}");
    assert!(ok.iter().any(|b| b.starts_with("gen2")), "{ok:?}");
}

// --- the scenarios ------------------------------------------------------------

/// Spawn mode, from an in-process server on `old` to a new process on `new`:
/// an idle keep-alive connection opened before the handover, and one busy
/// streaming a response during it, both carry on with the new process — same
/// TCP (and TLS) connection, next request answered by it — while fresh
/// connections keep being answered throughout.
fn spawn_moves_open_connections(old: Rt, new: Rt, tls: bool) {
    let upgrade = Upgrade::new();
    let (port, old_server) = start_local(tls, |port| {
        let upgrade = upgrade.clone();
        std::thread::spawn(move || serve("gen1", port, upgrade, tls, old))
    });
    let addr: SocketAddr = ([127, 0, 0, 1], port).into();
    let me = std::process::id();

    let mut idle = KeepAlive::connect(addr, tls).unwrap();
    assert_eq!(idle.request("/").unwrap(), format!("gen1:{me}"));
    let mut busy = KeepAlive::connect(addr, tls).unwrap();
    busy.send(b"GET /slow HTTP/1.1\r\nHost: t\r\n\r\n").unwrap();
    let slow_head = busy.read_head().unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let client = client_loop(addr, tls, Arc::clone(&stop));
    std::thread::sleep(Duration::from_millis(150));

    let child_pid = Arc::new(Mutex::new(0));
    let pid_slot = Arc::clone(&child_pid);
    upgrade
        .spawn_with(|env| {
            let child = Command::new(std::env::current_exe().unwrap())
                .args(role_args())
                .env(ROLE, "spawn-new")
                .env(PORT, port.to_string())
                .env(TLS, if tls { "1" } else { "" })
                .env(RT, new.name())
                .envs(env)
                .stdout(Stdio::null())
                .spawn()?;
            *pid_slot.lock().unwrap() = child.id();
            Ok::<_, std::io::Error>(child)
        })
        .unwrap();
    let new_pid = *child_pid.lock().unwrap();

    // The streaming response is finished by the old process, intact.
    assert_eq!(busy.read_body(&slow_head).unwrap(), slow_body("gen1", me));
    // The old server stops once every connection has moved: well before an
    // idle keep-alive connection would have timed out.
    let started = Instant::now();
    old_server.join().unwrap().unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(15),
        "old server lingered"
    );

    // Both connections are still open and now served by the new process.
    for _ in 0..2 {
        assert_eq!(idle.request("/").unwrap(), format!("gen2:{new_pid}"));
        assert_eq!(busy.request("/").unwrap(), format!("gen2:{new_pid}"));
    }
    wait_for_generation(addr, tls, "gen2");
    std::thread::sleep(Duration::from_millis(100));
    stop.store(true, Ordering::SeqCst);
    let (ok, errors) = client.join().unwrap();
    let _ = fetch(addr, "/quit", tls);
    assert_no_refusal(&ok, &errors);
}

/// Exec mode, from a server process on `old` that execs into one on `new`:
/// the same, with the new image inheriting the connections (and the PID).
fn exec_moves_open_connections(old: Rt, new: Rt, tls: bool) {
    let (port, mut old_server) = start_exec_old(old, new, tls);
    let addr: SocketAddr = ([127, 0, 0, 1], port).into();
    let pid = old_server.id();

    let mut idle = KeepAlive::connect(addr, tls).unwrap();
    assert_eq!(idle.request("/").unwrap(), format!("gen1:{pid}"));
    let mut busy = KeepAlive::connect(addr, tls).unwrap();
    busy.send(b"GET /slow HTTP/1.1\r\nHost: t\r\n\r\n").unwrap();
    let slow_head = busy.read_head().unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let client = client_loop(addr, tls, Arc::clone(&stop));
    std::thread::sleep(Duration::from_millis(150));

    let started = Instant::now();
    assert_eq!(fetch(addr, "/exec", tls).unwrap(), "execing");
    assert_eq!(busy.read_body(&slow_head).unwrap(), slow_body("gen1", pid));
    wait_for_generation(addr, tls, "gen2");
    // The exec waited for the stream, not for idle connections to time out.
    assert!(started.elapsed() < Duration::from_secs(15), "exec lingered");

    for _ in 0..2 {
        assert_eq!(idle.request("/").unwrap(), format!("gen2:{pid}"));
        assert_eq!(busy.request("/").unwrap(), format!("gen2:{pid}"));
    }
    std::thread::sleep(Duration::from_millis(100));
    stop.store(true, Ordering::SeqCst);
    let (ok, errors) = client.join().unwrap();
    let _ = fetch(addr, "/quit", tls);
    let status = old_server.wait().unwrap();
    assert!(status.success(), "{status}");
    assert_no_refusal(&ok, &errors);
}

#[test]
fn mio_spawn_moves_open_plain_connections() {
    spawn_moves_open_connections(Rt::Mio, Rt::Mio, false);
}

#[test]
fn mio_spawn_moves_open_tls_connections() {
    spawn_moves_open_connections(Rt::Mio, Rt::Mio, true);
}

#[test]
fn mio_exec_moves_open_plain_connections() {
    exec_moves_open_connections(Rt::Mio, Rt::Mio, false);
}

#[test]
fn mio_exec_moves_open_tls_connections() {
    exec_moves_open_connections(Rt::Mio, Rt::Mio, true);
}

#[test]
fn tokio_multi_thread_spawn_moves_open_plain_connections() {
    spawn_moves_open_connections(Rt::TokioMulti, Rt::TokioMulti, false);
}

#[test]
fn tokio_multi_thread_spawn_moves_open_tls_connections() {
    spawn_moves_open_connections(Rt::TokioMulti, Rt::TokioMulti, true);
}

#[test]
fn tokio_multi_thread_exec_moves_open_plain_connections() {
    exec_moves_open_connections(Rt::TokioMulti, Rt::TokioMulti, false);
}

#[test]
fn tokio_multi_thread_exec_moves_open_tls_connections() {
    exec_moves_open_connections(Rt::TokioMulti, Rt::TokioMulti, true);
}

#[test]
fn tokio_current_thread_spawn_moves_open_plain_connections() {
    spawn_moves_open_connections(Rt::TokioCurrent, Rt::TokioCurrent, false);
}

#[test]
fn tokio_current_thread_spawn_moves_open_tls_connections() {
    spawn_moves_open_connections(Rt::TokioCurrent, Rt::TokioCurrent, true);
}

#[test]
fn tokio_current_thread_exec_moves_open_plain_connections() {
    exec_moves_open_connections(Rt::TokioCurrent, Rt::TokioCurrent, false);
}

#[test]
fn tokio_current_thread_exec_moves_open_tls_connections() {
    exec_moves_open_connections(Rt::TokioCurrent, Rt::TokioCurrent, true);
}

// --- across runtimes: the session state format is runtime-agnostic ------------

#[test]
fn threadpool_to_tokio_spawn_moves_open_tls_connections() {
    spawn_moves_open_connections(Rt::ThreadPool, Rt::TokioMulti, true);
}

#[test]
fn tokio_to_mio_spawn_moves_open_plain_connections() {
    spawn_moves_open_connections(Rt::TokioCurrent, Rt::Mio, false);
}

#[test]
fn mio_to_threadpool_exec_moves_open_tls_connections() {
    exec_moves_open_connections(Rt::Mio, Rt::ThreadPool, true);
}

#[test]
fn threadpool_to_mio_exec_moves_open_plain_connections() {
    exec_moves_open_connections(Rt::ThreadPool, Rt::Mio, false);
}
