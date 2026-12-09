//! End-to-end seamless-upgrade tests for HTTP/2: open HTTP/2-over-TLS
//! connections move to the new process with their TLS and HTTP/2 state
//! (HPACK dynamic tables included), so the client keeps using them unaware.
//!
//! As in `tests/upgrade.rs`, the test binary doubles as the server processes:
//! when `HTTPSD_TEST_ROLE` is set, the `role_entry` test turns into the
//! requested server role instead of being a no-op. The parent test drives it
//! as a client, speaking HTTP/2 through a minimal hand-rolled client.
#![cfg(all(unix, feature = "upgrade", feature = "rt-threadpool", feature = "h2"))]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use compcol::hpack::{HeaderField, HpackDecoder, HpackEncoder};
use httpsd::upgrade::Upgrade;
use httpsd::{Request, Response, Server};

const ROLE: &str = "HTTPSD_TEST_ROLE";
const PORT: &str = "HTTPSD_TEST_PORT";
/// Chunks (100 ms apart) of the `/slow` streaming response.
const SLOW_CHUNKS: usize = 20;
/// A request header the client's HPACK encoder indexes, so later requests
/// carry it as a bare dynamic-table reference.
const CLIENT_TOKEN: &str = "client-token-0123456789abcdef";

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

/// An HTTPS server answering `<generation>:<pid>` (fresh self-signed
/// certificate: each process has its own) and echoing the `x-client` request
/// header as `x-seen`, with a constant `x-resp` header (both of which the
/// server's HPACK encoder indexes). `/quit` exits the process, `/exec` (old
/// exec-mode role) triggers an in-place handover, and `/slow` streams a body
/// over ~2 s, ending with `<generation>:<pid>`.
fn serve(generation: &'static str, port: u16, upgrade: Upgrade) -> httpsd::Result<()> {
    let u = upgrade.clone();
    Server::bind(("127.0.0.1", port))?
        .tls(httpsd::tls::TlsAcceptor::self_signed(&["localhost"])?)
        .workers(4)
        .handler(move |req: &Request| {
            let resp = match req.path() {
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
                        let err = u.exec_with(|env| {
                            use std::os::unix::process::CommandExt;
                            Command::new(exe)
                                .args(role_args())
                                .env(ROLE, "exec-new")
                                .envs(env)
                                .exec()
                        });
                        eprintln!("exec handover failed: {err}");
                        std::process::exit(3);
                    });
                    Response::text("execing")
                }
                _ => Response::text(format!("{generation}:{}", std::process::id())),
            };
            let seen = req.headers().get("x-client").unwrap_or("-").to_owned();
            resp.header("x-seen", seen)
                .header("x-resp", "server-token-fedcba9876543210")
        })
        .upgrade(upgrade)
        .run()
}

/// Not a test of its own: the body of the child server processes.
#[test]
fn role_entry() {
    let Ok(role) = std::env::var(ROLE) else {
        return;
    };
    let port: u16 = std::env::var(PORT).unwrap().parse().unwrap();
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
    serve(generation, port, upgrade).unwrap();
    // A handed-over (spawn) server returns once drained; keep the process from
    // reporting success to nobody.
    std::process::exit(0);
}

// --- a minimal HTTP/2-over-TLS client -----------------------------------------

mod ty {
    pub const DATA: u8 = 0x0;
    pub const HEADERS: u8 = 0x1;
    pub const RST_STREAM: u8 = 0x3;
    pub const SETTINGS: u8 = 0x4;
    pub const PING: u8 = 0x6;
    pub const GOAWAY: u8 = 0x7;
    pub const WINDOW_UPDATE: u8 = 0x8;
    pub const CONTINUATION: u8 = 0x9;
}
const END_STREAM: u8 = 0x1;
const ACK: u8 = 0x1;
const END_HEADERS: u8 = 0x4;
const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

fn err(why: impl std::fmt::Display) -> std::io::Error {
    std::io::Error::other(why.to_string())
}

fn frame(t: u8, flags: u8, sid: u32, payload: &[u8]) -> Vec<u8> {
    let mut f = (payload.len() as u32).to_be_bytes()[1..].to_vec();
    f.extend_from_slice(&[t, flags]);
    f.extend_from_slice(&sid.to_be_bytes());
    f.extend_from_slice(payload);
    f
}

/// A response: status, header fields, body.
struct Answer {
    status: String,
    headers: Vec<(String, String)>,
    body: String,
}

impl Answer {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }
}

/// One HTTP/2 connection over TLS (purecrypto client that trusts any
/// certificate: test only). Keeps its HPACK contexts for its whole life.
struct H2 {
    sock: TcpStream,
    tls: purecrypto::tls::Connection,
    enc: HpackEncoder,
    dec: HpackDecoder,
    next_sid: u32,
    /// Received plaintext not yet parsed into frames.
    buf: Vec<u8>,
}

impl H2 {
    fn connect(addr: SocketAddr) -> std::io::Result<H2> {
        use purecrypto::rng::OsRng;
        use purecrypto::tls::{Config, Connection};
        let sock = TcpStream::connect_timeout(&addr, Duration::from_secs(5))?;
        sock.set_read_timeout(Some(Duration::from_secs(20)))?;
        let cfg = Config::builder()
            .rng(Arc::new(OsRng))
            .tls_only()
            .verify_certificates(false)
            .server_name("localhost")
            .alpn(vec![b"h2".to_vec()])
            .build();
        let tls = Connection::client(&cfg).map_err(|e| err(format!("tls: {e:?}")))?;
        let mut c = H2 {
            sock,
            tls,
            enc: HpackEncoder::new(),
            dec: HpackDecoder::default(),
            next_sid: 1,
            buf: Vec::new(),
        };
        loop {
            let out = c.tls.pop().map_err(|e| err(format!("tls: {e:?}")))?;
            if !out.is_empty() {
                c.sock.write_all(&out)?;
            }
            if c.tls.is_handshake_complete() {
                break;
            }
            c.read_more()?;
        }
        if c.tls.alpn_selected() != Some(&b"h2"[..]) {
            return Err(err("the server did not select h2"));
        }
        let mut hello = PREFACE.to_vec();
        hello.extend(frame(ty::SETTINGS, 0, 0, &[]));
        c.send(&hello)?;
        // Wait for the server's SETTINGS (acknowledged by `next_frame`).
        loop {
            let (t, flags, _, _) = c.next_frame()?;
            if t == ty::SETTINGS && flags & ACK == 0 {
                break;
            }
        }
        Ok(c)
    }

    fn send(&mut self, data: &[u8]) -> std::io::Result<()> {
        self.tls
            .send(data)
            .map_err(|e| err(format!("tls: {e:?}")))?;
        let out = self.tls.pop().map_err(|e| err(format!("tls: {e:?}")))?;
        self.sock.write_all(&out)
    }

    fn read_more(&mut self) -> std::io::Result<()> {
        let mut tmp = [0u8; 16 * 1024];
        let n = self.sock.read(&mut tmp)?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "connection closed",
            ));
        }
        let mut data = &tmp[..n];
        while !data.is_empty() {
            let used = self
                .tls
                .feed(data)
                .map_err(|e| err(format!("tls: {e:?}")))?;
            if used == 0 {
                break;
            }
            data = &data[used..];
        }
        loop {
            let chunk = self.tls.recv().map_err(|e| err(format!("tls: {e:?}")))?;
            if chunk.is_empty() {
                break;
            }
            self.buf.extend_from_slice(&chunk);
        }
        Ok(())
    }

    /// The next frame, answering connection-level control frames on the way
    /// (SETTINGS and PING are acknowledged; GOAWAY is an error).
    fn next_frame(&mut self) -> std::io::Result<(u8, u8, u32, Vec<u8>)> {
        loop {
            if self.buf.len() >= 9 {
                let len = u32::from_be_bytes([0, self.buf[0], self.buf[1], self.buf[2]]) as usize;
                if self.buf.len() >= 9 + len {
                    let (t, flags) = (self.buf[3], self.buf[4]);
                    let sid = u32::from_be_bytes(self.buf[5..9].try_into().unwrap()) & 0x7fff_ffff;
                    let payload = self.buf[9..9 + len].to_vec();
                    self.buf.drain(..9 + len);
                    match t {
                        ty::SETTINGS if flags & ACK == 0 => {
                            self.send(&frame(ty::SETTINGS, ACK, 0, &[]))?;
                        }
                        ty::PING if flags & ACK == 0 => {
                            self.send(&frame(ty::PING, ACK, 0, &payload))?;
                        }
                        ty::GOAWAY => return Err(err("the server sent GOAWAY")),
                        _ => {}
                    }
                    return Ok((t, flags, sid, payload));
                }
            }
            self.read_more()?;
        }
    }

    /// Send a GET for `path` (with the indexed `x-client` header) and return
    /// its stream id and the size of the header block sent.
    fn start(&mut self, path: &str) -> std::io::Result<(u32, usize)> {
        let sid = self.next_sid;
        self.next_sid += 2;
        let block = self.enc.encode(&request_fields(path));
        self.send(&frame(ty::HEADERS, END_HEADERS | END_STREAM, sid, &block))?;
        Ok((sid, block.len()))
    }

    /// Read the response head on `sid`.
    fn read_head(&mut self, sid: u32) -> std::io::Result<(Vec<(String, String)>, bool)> {
        let mut block = Vec::new();
        loop {
            let (t, flags, s, payload) = self.next_frame()?;
            if s != sid {
                continue;
            }
            match t {
                ty::HEADERS | ty::CONTINUATION => {
                    block.extend_from_slice(&payload);
                    if flags & END_HEADERS != 0 {
                        let fields = self
                            .dec
                            .decode(&block)
                            .map_err(|e| err(format!("hpack: {e}")))?;
                        let fields = fields
                            .into_iter()
                            .map(|f| {
                                (
                                    String::from_utf8_lossy(&f.name).into_owned(),
                                    String::from_utf8_lossy(&f.value).into_owned(),
                                )
                            })
                            .collect();
                        return Ok((fields, flags & END_STREAM != 0));
                    }
                }
                ty::RST_STREAM => return Err(err(format!("stream {sid} was reset"))),
                _ => return Err(err(format!("unexpected frame type {t} before headers"))),
            }
        }
    }

    /// Read the response body on `sid` up to END_STREAM, returning the
    /// connection-level flow-control credit as data arrives.
    fn read_body(&mut self, sid: u32) -> std::io::Result<String> {
        let mut body = Vec::new();
        loop {
            let (t, flags, s, payload) = self.next_frame()?;
            if s != sid {
                continue;
            }
            match t {
                ty::DATA => {
                    if !payload.is_empty() {
                        let n = (payload.len() as u32).to_be_bytes();
                        self.send(&frame(ty::WINDOW_UPDATE, 0, 0, &n))?;
                    }
                    body.extend_from_slice(&payload);
                    if flags & END_STREAM != 0 {
                        return Ok(String::from_utf8_lossy(&body).into_owned());
                    }
                }
                ty::WINDOW_UPDATE => {}
                ty::RST_STREAM => return Err(err(format!("stream {sid} was reset"))),
                _ => return Err(err(format!("unexpected frame type {t} in a body"))),
            }
        }
    }

    /// One request on this connection.
    fn request(&mut self, path: &str) -> std::io::Result<Answer> {
        let (sid, _) = self.start(path)?;
        self.answer(sid)
    }

    fn answer(&mut self, sid: u32) -> std::io::Result<Answer> {
        let (headers, ended) = self.read_head(sid)?;
        let body = if ended {
            String::new()
        } else {
            self.read_body(sid)?
        };
        let status = headers
            .iter()
            .find(|(n, _)| n == ":status")
            .map(|(_, v)| v.clone())
            .unwrap_or_default();
        Ok(Answer {
            status,
            headers,
            body,
        })
    }
}

fn request_fields(path: &str) -> Vec<HeaderField> {
    vec![
        HeaderField::new(b":method", b"GET"),
        HeaderField::new(b":scheme", b"https"),
        HeaderField::new(b":authority", b"localhost"),
        HeaderField::new(b":path", path.as_bytes()),
        HeaderField::new(b"x-client", CLIENT_TOKEN.as_bytes()),
    ]
}

/// One request on a fresh connection; returns the body of a `200`.
fn fetch(addr: SocketAddr, path: &str) -> std::io::Result<String> {
    let a = H2::connect(addr)?.request(path)?;
    if a.status != "200" {
        return Err(err(format!("unexpected status {}", a.status)));
    }
    Ok(a.body)
}

// --- harness ------------------------------------------------------------------

/// Wait until the server answers (initial startup only). `alive` reports
/// whether the server is still starting; `false` (e.g. its bind failed) makes
/// this return `false` at once.
fn wait_up_or_dead(addr: SocketAddr, mut alive: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + Duration::from_secs(20);
    while fetch(addr, "/").is_err() {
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
    start: impl Fn(u16) -> std::thread::JoinHandle<T>,
) -> (u16, std::thread::JoinHandle<T>) {
    loop {
        let port = free_port();
        let handle = start(port);
        if wait_up_or_dead(([127, 0, 0, 1], port).into(), || !handle.is_finished()) {
            return (port, handle);
        }
    }
}

/// Start the old exec-mode server process on a free port, as in
/// [`start_local`].
fn start_exec_old() -> (u16, std::process::Child) {
    loop {
        let port = free_port();
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(role_args())
            .env(ROLE, "exec-old")
            .env(PORT, port.to_string())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        if wait_up_or_dead(([127, 0, 0, 1], port).into(), || {
            child.try_wait().unwrap().is_none()
        }) {
            return (port, child);
        }
    }
}

fn wait_for_generation(addr: SocketAddr, generation: &str) {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if let Ok(body) = fetch(addr, "/")
            && body.starts_with(generation)
        {
            return;
        }
        assert!(Instant::now() < deadline, "{generation} never took over");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// The body `/slow` ends with, for `generation` served by `pid`.
fn slow_body(generation: &str, pid: u32) -> String {
    let mut s: String = (0..SLOW_CHUNKS).map(|i| format!("chunk{i}\n")).collect();
    s.push_str(&format!("{generation}:{pid}"));
    s
}

/// Size of the header block a fresh HPACK encoder (empty dynamic table)
/// produces for a request to `path`.
fn fresh_block_len(path: &str) -> usize {
    HpackEncoder::new().encode(&request_fields(path)).len()
}

/// A few requests on `conn` answered by `generation` running as `pid`: fills
/// the HPACK dynamic tables in both directions.
fn warm_up(conn: &mut H2, generation: &str, pid: u32) {
    for _ in 0..3 {
        let a = conn.request("/").unwrap();
        assert_eq!(a.status, "200");
        assert_eq!(a.body, format!("{generation}:{pid}"));
        assert_eq!(a.header("x-seen"), Some(CLIENT_TOKEN));
    }
}

/// After the handover: `conn`'s next requests are answered by `generation`
/// running as `pid`, over the same TLS + HTTP/2 connection. The requests'
/// `x-client` header is a bare reference into the dynamic table the old
/// process built (the server must decode it from the carried-over state), and
/// the responses' headers likewise for the client's decoder.
fn served_by(conn: &mut H2, generation: &str, pid: u32) {
    for _ in 0..2 {
        let (sid, sent) = conn.start("/").unwrap();
        assert!(
            sent < fresh_block_len("/"),
            "the request must reference the dynamic table"
        );
        let a = conn.answer(sid).unwrap();
        assert_eq!(a.status, "200");
        assert_eq!(a.body, format!("{generation}:{pid}"));
        assert_eq!(a.header("x-seen"), Some(CLIENT_TOKEN));
        assert_eq!(a.header("x-resp"), Some("server-token-fedcba9876543210"));
    }
}

/// Spawn mode: an idle HTTP/2 connection opened before the handover, and one
/// busy streaming a response during it, both carry on with the new process —
/// same TCP, TLS and HTTP/2 connection, next requests answered by it. The
/// streaming response is finished by the old process first.
#[test]
fn spawn_moves_open_h2_connections() {
    let upgrade = Upgrade::new();
    upgrade.set_probation(Duration::ZERO);
    let (port, old) = start_local(|port| {
        let upgrade = upgrade.clone();
        std::thread::spawn(move || serve("gen1", port, upgrade))
    });
    let addr: SocketAddr = ([127, 0, 0, 1], port).into();
    let me = std::process::id();

    let mut idle = H2::connect(addr).unwrap();
    warm_up(&mut idle, "gen1", me);
    let mut busy = H2::connect(addr).unwrap();
    warm_up(&mut busy, "gen1", me);
    let (slow, _) = busy.start("/slow").unwrap();
    let (slow_head, ended) = busy.read_head(slow).unwrap();
    assert!(!ended);
    assert!(slow_head.iter().any(|(n, v)| n == ":status" && v == "200"));

    let child_pid = Arc::new(Mutex::new(0));
    let pid_slot = Arc::clone(&child_pid);
    upgrade
        .spawn_with(|env| {
            let child = Command::new(std::env::current_exe().unwrap())
                .args(role_args())
                .env(ROLE, "spawn-new")
                .env(PORT, port.to_string())
                .envs(env)
                .stdout(Stdio::null())
                .spawn()?;
            *pid_slot.lock().unwrap() = child.id();
            Ok::<_, std::io::Error>(child)
        })
        .unwrap();
    let new = *child_pid.lock().unwrap();

    // The streaming response is finished by the old process, intact.
    assert_eq!(busy.read_body(slow).unwrap(), slow_body("gen1", me));
    // The old server stops once every connection has moved: well before an
    // idle connection would have timed out.
    let started = Instant::now();
    old.join().unwrap().unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(15),
        "old server lingered"
    );

    served_by(&mut idle, "gen2", new);
    served_by(&mut busy, "gen2", new);
    let _ = fetch(addr, "/quit");
}

/// Exec mode: the same, with the new image inheriting the connections.
#[test]
fn exec_moves_open_h2_connections() {
    let (port, mut old) = start_exec_old();
    let addr: SocketAddr = ([127, 0, 0, 1], port).into();
    let pid = old.id();

    let mut idle = H2::connect(addr).unwrap();
    warm_up(&mut idle, "gen1", pid);
    let mut busy = H2::connect(addr).unwrap();
    warm_up(&mut busy, "gen1", pid);
    let (slow, _) = busy.start("/slow").unwrap();
    let (_, ended) = busy.read_head(slow).unwrap();
    assert!(!ended);

    let started = Instant::now();
    assert_eq!(fetch(addr, "/exec").unwrap(), "execing");
    assert_eq!(busy.read_body(slow).unwrap(), slow_body("gen1", pid));
    wait_for_generation(addr, "gen2");
    // The exec waited for the stream, not for idle connections to time out.
    assert!(started.elapsed() < Duration::from_secs(15), "exec lingered");

    // Same process, new image, same connections.
    served_by(&mut idle, "gen2", pid);
    served_by(&mut busy, "gen2", pid);
    let _ = fetch(addr, "/quit");
    let status = old.wait().unwrap();
    assert!(status.success(), "{status}");
}
