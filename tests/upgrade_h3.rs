//! End-to-end seamless-upgrade tests for HTTP/3: real processes sharing the
//! QUIC socket while a client keeps its QUIC connection open across the
//! handover.
//!
//! As in `tests/upgrade.rs`, the test binary doubles as the server processes:
//! when `HTTPSD_TEST_ROLE` is set, the `role_entry` test turns into the
//! requested server role. The parent test drives it as an HTTP/3 client.
// `Server` is only exported along with a TCP runtime.
#![cfg(all(
    unix,
    feature = "upgrade",
    feature = "h3",
    any(feature = "rt-threadpool", feature = "rt-tokio", feature = "rt-mio")
))]

use std::net::{SocketAddr, UdpSocket};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use compcol::hpack::HeaderField;
use compcol::qpack::{QpackDecoder, QpackEncoder};
use purecrypto::quic::{QuicConfig, QuicConnection, StreamId};

use httpsd::upgrade::Upgrade;
use httpsd::{Request, Response, Server};

const ROLE: &str = "HTTPSD_TEST_ROLE";
const PORT: &str = "HTTPSD_TEST_PORT";
/// Chunks (100 ms apart) of the `/slow` streaming response.
const SLOW_CHUNKS: usize = 20;
/// Chunks (100 ms apart) of the `/slower` streaming response.
const SLOWER_CHUNKS: usize = 50;

/// Arguments that make a re-run of this test binary execute only `role_entry`.
fn role_args() -> [&'static str; 4] {
    ["--exact", "role_entry", "--nocapture", "--test-threads=1"]
}

fn free_udp_port() -> u16 {
    UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// An HTTP/3 server over a fresh self-signed certificate (each process has
/// its own) answering `<generation>:<pid>`; `/quit` exits the process,
/// `/exec` triggers an in-place handover (old exec-mode role), and `/slow`
/// (`/slower`) streams a body over ~2 s (~5 s), ending with
/// `<generation>:<pid>`.
fn serve_h3(generation: &'static str, port: u16, upgrade: Upgrade) -> httpsd::Result<()> {
    let u = upgrade.clone();
    let slow = move |chunks: usize| {
        let (tx, body) = httpsd::Body::channel();
        std::thread::spawn(move || {
            for i in 0..chunks {
                std::thread::sleep(Duration::from_millis(100));
                if tx.send(format!("chunk{i}\n")).is_err() {
                    return;
                }
            }
            let _ = tx.send(format!("{generation}:{}", std::process::id()));
            tx.finish();
        });
        Response::new(httpsd::StatusCode::OK).body(body)
    };
    Server::bind(("127.0.0.1", port))?
        .tls(httpsd::tls::TlsAcceptor::self_signed(&["localhost"])?)
        .handler(move |req: &Request| match req.path() {
            "/slow" => slow(SLOW_CHUNKS),
            "/slower" => slow(SLOWER_CHUNKS),
            "/quit" => {
                std::thread::spawn(|| {
                    std::thread::sleep(Duration::from_millis(100));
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
        })
        .upgrade(upgrade)
        .run_h3()
}

/// Not a test of its own: the body of the child server processes.
#[test]
fn role_entry() {
    let Ok(role) = std::env::var(ROLE) else {
        return;
    };
    // A test that fails before telling its servers to quit must not leave
    // them running (holding the harness's output pipe open, too).
    std::thread::spawn(|| {
        std::thread::sleep(Duration::from_secs(120));
        std::process::exit(4);
    });
    let port: u16 = std::env::var(PORT).unwrap().parse().unwrap();
    let upgrade = Upgrade::from_env().unwrap();
    let generation = match role.as_str() {
        "spawn-new" | "exec-new" => {
            assert!(upgrade.is_upgraded(), "{role} must inherit the socket");
            "gen2"
        }
        "exec-old" => {
            upgrade.set_migration_timeout(Duration::from_secs(10));
            "gen1"
        }
        other => panic!("unknown role {other}"),
    };
    serve_h3(generation, port, upgrade).unwrap();
    // A handed-over (spawn) server returns once its connections moved.
    std::process::exit(0);
}

// --- a minimal HTTP/3 client --------------------------------------------------

/// A purecrypto QUIC client config that trusts any certificate (test only).
#[allow(clippy::field_reassign_with_default)] // QuicConfig is non-exhaustive
fn client_config() -> QuicConfig {
    let tls = purecrypto::tls::Config::builder()
        .rng(Arc::new(purecrypto::rng::OsRng))
        .tls_only()
        .server_name("localhost")
        .verify_certificates(false)
        .alpn(vec![b"h3".to_vec()])
        .build();
    let mut cfg = QuicConfig::default();
    cfg.tls = tls;
    let tp = &mut cfg.transport_params;
    tp.initial_max_data = Some(1 << 20);
    tp.initial_max_stream_data_bidi_local = Some(1 << 16);
    tp.initial_max_stream_data_bidi_remote = Some(1 << 16);
    tp.initial_max_stream_data_uni = Some(1 << 16);
    tp.initial_max_streams_bidi = Some(8);
    tp.initial_max_streams_uni = Some(8);
    cfg
}

fn put_varint(out: &mut Vec<u8>, v: u64) {
    if v < 1 << 6 {
        out.push(v as u8);
    } else if v < 1 << 14 {
        out.extend_from_slice(&((v as u16) | 0x4000).to_be_bytes());
    } else {
        out.extend_from_slice(&((v as u32) | 0x8000_0000).to_be_bytes());
    }
}

fn get_varint(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let first = *buf.get(*pos)?;
    let len = 1usize << (first >> 6);
    let bytes = buf.get(*pos + 1..*pos + len)?;
    let mut v = u64::from(first & 0x3f);
    for &b in bytes {
        v = (v << 8) | u64::from(b);
    }
    *pos += len;
    Some(v)
}

/// Status and body of a complete HTTP/3 response stream.
fn parse_response(buf: &[u8]) -> Result<(u16, String), String> {
    let mut pos = 0;
    let mut status = 0;
    let mut body = Vec::new();
    while pos < buf.len() {
        let ty = get_varint(buf, &mut pos).ok_or("truncated frame")?;
        let len = get_varint(buf, &mut pos).ok_or("truncated frame")? as usize;
        let payload = buf.get(pos..pos + len).ok_or("truncated frame")?;
        pos += len;
        match ty {
            0x1 => {
                let fields = QpackDecoder::with_limits(0, 1 << 16)
                    .decode_field_section(payload)
                    .map_err(|e| format!("qpack: {e:?}"))?;
                let st = fields
                    .iter()
                    .find(|f| f.name == b":status")
                    .ok_or("no :status")?;
                status = std::str::from_utf8(&st.value)
                    .ok()
                    .and_then(|s| s.parse().ok())
                    .ok_or("bad :status")?;
            }
            0x0 => body.extend_from_slice(payload),
            _ => {}
        }
    }
    Ok((status, String::from_utf8_lossy(&body).into_owned()))
}

/// One QUIC connection to the server, pumped by hand.
struct H3Client {
    sock: UdpSocket,
    server: SocketAddr,
    quic: QuicConnection,
    created: Instant,
}

impl H3Client {
    fn connect(server: SocketAddr) -> Result<H3Client, String> {
        let sock = UdpSocket::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
        sock.set_read_timeout(Some(Duration::from_millis(5)))
            .map_err(|e| e.to_string())?;
        let quic = QuicConnection::client(client_config(), "localhost")
            .map_err(|e| format!("client: {e:?}"))?;
        let mut c = H3Client {
            sock,
            server,
            quic,
            created: Instant::now(),
        };
        c.pump_until(Duration::from_secs(3), |c| {
            Ok(c.quic.is_handshake_complete())
        })?;
        Ok(c)
    }

    fn flush(&mut self) {
        loop {
            let dg = self.quic.pop_datagram();
            if dg.is_empty() {
                break;
            }
            let _ = self.sock.send_to(&dg, self.server);
        }
    }

    /// Exchange datagrams until `done` (or it fails), for at most `limit`.
    fn pump_until(
        &mut self,
        limit: Duration,
        mut done: impl FnMut(&mut H3Client) -> Result<bool, String>,
    ) -> Result<(), String> {
        let deadline = Instant::now() + limit;
        let mut buf = [0u8; 2048];
        loop {
            self.flush();
            if done(self)? {
                self.flush();
                return Ok(());
            }
            if self.quic.is_closed() {
                return Err("connection closed".into());
            }
            if Instant::now() >= deadline {
                return Err("timed out".into());
            }
            if let Ok((n, _)) = self.sock.recv_from(&mut buf) {
                let _ = self.quic.feed_datagram(&buf[..n]);
            }
            let elapsed = self.created.elapsed();
            if self.quic.next_timeout().is_some_and(|t| t <= elapsed) {
                self.quic.on_timeout(elapsed);
            }
        }
    }

    /// Keep the connection serviced for `dur` (so ACKs flow both ways).
    fn settle(&mut self, dur: Duration) {
        let until = Instant::now() + dur;
        let _ = self.pump_until(
            dur + Duration::from_secs(1),
            |_| Ok(Instant::now() >= until),
        );
    }

    /// Send a GET for `path` on a new request stream.
    fn start(&mut self, path: &str) -> Result<StreamId, String> {
        let id = self.quic.open_bidi().map_err(|e| format!("{e:?}"))?;
        let fields = [
            HeaderField::new(b":method", b"GET"),
            HeaderField::new(b":scheme", b"https"),
            HeaderField::new(b":authority", b"localhost"),
            HeaderField::new(b":path", path.as_bytes()),
        ];
        let block = QpackEncoder::new().encode_field_section(&fields);
        let mut req = Vec::new();
        put_varint(&mut req, 0x1);
        put_varint(&mut req, block.len() as u64);
        req.extend_from_slice(&block);
        self.quic.write(id, &req).map_err(|e| format!("{e:?}"))?;
        self.quic.finish(id).map_err(|e| format!("{e:?}"))?;
        Ok(id)
    }

    /// Read response bytes of `id` into `raw` until `until(raw)` holds or
    /// the stream ends; returns whether it ended.
    fn read(
        &mut self,
        id: StreamId,
        raw: &mut Vec<u8>,
        limit: Duration,
        until: impl Fn(&[u8]) -> bool,
    ) -> Result<bool, String> {
        let mut fin = false;
        self.pump_until(limit, |c| {
            let mut buf = [0u8; 4096];
            loop {
                match c.quic.read(id, &mut buf) {
                    Ok((0, f)) => {
                        fin = f;
                        break;
                    }
                    Ok((n, f)) => {
                        raw.extend_from_slice(&buf[..n]);
                        if f {
                            fin = true;
                            break;
                        }
                    }
                    Err(e) => return Err(format!("stream failed: {e:?}")),
                }
            }
            Ok(fin || until(raw))
        })?;
        Ok(fin)
    }

    /// A whole request: status and body.
    fn get(&mut self, path: &str) -> Result<(u16, String), String> {
        let id = self.start(path)?;
        let mut raw = Vec::new();
        self.read(id, &mut raw, Duration::from_secs(5), |_| false)?;
        parse_response(&raw)
    }

    /// A request answered `200`: its body.
    fn body(&mut self, path: &str) -> Result<String, String> {
        match self.get(path)? {
            (200, body) => Ok(body),
            (status, body) => Err(format!("status {status}: {body}")),
        }
    }
}

/// One request on a fresh connection (left cleanly acknowledged).
fn fetch(addr: SocketAddr, path: &str) -> Result<String, String> {
    let mut c = H3Client::connect(addr)?;
    let body = c.body(path)?;
    c.settle(Duration::from_millis(50));
    Ok(body)
}

/// Wait until the server answers on `addr` (startup only); `false` at once if
/// `alive` says it died (e.g. its bind failed).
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

/// Start the old server in this process on a free port and wait for it.
fn start_local(upgrade: &Upgrade) -> (SocketAddr, std::thread::JoinHandle<httpsd::Result<()>>) {
    loop {
        let port = free_udp_port();
        let u = upgrade.clone();
        let handle = std::thread::spawn(move || serve_h3("gen1", port, u));
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        if wait_up_or_dead(addr, || !handle.is_finished()) {
            return (addr, handle);
        }
    }
}

/// Hand `upgrade`'s servers over to a new `spawn-new` process, from another
/// thread (the caller keeps its clients serviced meanwhile); yields the new
/// process's PID.
fn spawn_new(upgrade: &Upgrade, port: u16) -> std::thread::JoinHandle<u32> {
    let upgrade = upgrade.clone();
    upgrade.set_probation(Duration::ZERO);
    std::thread::spawn(move || {
        let mut pid = 0;
        upgrade
            .spawn_with(|env| {
                let child = Command::new(std::env::current_exe().unwrap())
                    .args(role_args())
                    .env(ROLE, "spawn-new")
                    .env(PORT, port.to_string())
                    .envs(env)
                    .stdout(Stdio::null())
                    .spawn()?;
                pid = child.id();
                Ok::<_, std::io::Error>(child)
            })
            .unwrap();
        pid
    })
}

/// Service `client` until `old` (the old server's run) returned.
fn settle_until_finished<T>(client: &mut H3Client, old: &std::thread::JoinHandle<T>) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !old.is_finished() {
        assert!(Instant::now() < deadline, "the old server lingered");
        client.settle(Duration::from_millis(20));
    }
}

/// Spawn mode: an idle HTTP/3 connection opened before the handover carries
/// on with the new process — same QUIC connection, next request answered by
/// it.
#[test]
fn spawn_moves_idle_h3_connection() {
    let upgrade = Upgrade::new();
    let (addr, old) = start_local(&upgrade);
    let me = std::process::id();

    let mut client = H3Client::connect(addr).unwrap();
    assert_eq!(client.body("/").unwrap(), format!("gen1:{me}"));
    client.settle(Duration::from_millis(100));

    let started = Instant::now();
    let spawner = spawn_new(&upgrade, addr.port());
    settle_until_finished(&mut client, &old);
    old.join().unwrap().unwrap();
    // It moved as soon as it was idle, not at the migration deadline.
    assert!(
        started.elapsed() < Duration::from_secs(15),
        "the old server lingered"
    );
    let new = spawner.join().unwrap();

    for _ in 0..2 {
        assert_eq!(client.body("/").unwrap(), format!("gen2:{new}"));
    }
    // Fresh connections reach the new process too.
    assert_eq!(fetch(addr, "/").unwrap(), format!("gen2:{new}"));
    let _ = client.body("/quit");
}

/// Spawn mode: a request in flight during the handover (a slow streaming
/// response) completes — its packets forwarded through the new process to
/// the old one — then the connection moves and a later request on it is
/// answered by the new process.
#[test]
fn spawn_finishes_then_moves_busy_h3_connection() {
    let upgrade = Upgrade::new();
    let (addr, old) = start_local(&upgrade);
    let me = std::process::id();

    let mut client = H3Client::connect(addr).unwrap();
    let id = client.start("/slow").unwrap();
    let mut raw = Vec::new();
    let fin = client
        .read(id, &mut raw, Duration::from_secs(5), |raw| {
            raw.windows(6).any(|w| w == b"chunk0")
        })
        .unwrap();
    assert!(!fin, "the response must still be streaming");

    let spawner = spawn_new(&upgrade, addr.port());
    // The rest of the response, from the old process.
    let fin = client
        .read(id, &mut raw, Duration::from_secs(15), |_| false)
        .unwrap();
    assert!(fin);
    let (status, body) = parse_response(&raw).unwrap();
    assert_eq!(status, 200);
    let mut expect: String = (0..SLOW_CHUNKS).map(|i| format!("chunk{i}\n")).collect();
    expect.push_str(&format!("gen1:{me}"));
    assert_eq!(body, expect);
    let new = spawner.join().unwrap();
    assert!(
        !old.is_finished(),
        "the old server must have stayed for the stream"
    );

    // Then the connection moves, and the old server stops.
    settle_until_finished(&mut client, &old);
    old.join().unwrap().unwrap();
    for _ in 0..2 {
        assert_eq!(client.body("/").unwrap(), format!("gen2:{new}"));
    }
    let _ = client.body("/quit");
}

/// Start a `/slower` request on `client` and wait for its first chunk.
fn start_slower(client: &mut H3Client) -> (StreamId, Vec<u8>) {
    let id = client.start("/slower").unwrap();
    let mut raw = Vec::new();
    let fin = client
        .read(id, &mut raw, Duration::from_secs(5), |raw| {
            raw.windows(6).any(|w| w == b"chunk0")
        })
        .unwrap();
    assert!(!fin, "the response must still be streaming");
    (id, raw)
}

/// Spawn mode: a response still streaming well past the migration timeout
/// is not cut — the old process keeps serving it, the new one forwarding its
/// datagrams — and once it is done the connection still moves: a later
/// request on it is answered by the new process.
#[test]
fn spawn_serves_busy_h3_connection_past_the_migration_timeout() {
    let upgrade = Upgrade::new();
    upgrade.set_migration_timeout(Duration::from_secs(1));
    let (addr, old) = start_local(&upgrade);
    let me = std::process::id();

    let mut client = H3Client::connect(addr).unwrap();
    let (id, mut raw) = start_slower(&mut client);
    let spawner = spawn_new(&upgrade, addr.port());
    // Keep reading while the new process starts; note when it took over.
    let mut ready_at = None;
    let give_up = Instant::now() + Duration::from_secs(15);
    let fin = loop {
        assert!(
            client.quic.close_info().is_none(),
            "the connection was cut: {:?}",
            client.quic.close_info()
        );
        assert!(Instant::now() < give_up, "the response never ended");
        let fin = client
            .read(id, &mut raw, Duration::from_secs(15), |_| true)
            .unwrap();
        if ready_at.is_none() && spawner.is_finished() {
            ready_at = Some(Instant::now());
        }
        if fin {
            break fin;
        }
        client.settle(Duration::from_millis(10));
    };
    assert!(fin);
    let ready_at = ready_at.expect("the new process took over before the stream ended");
    assert!(
        ready_at.elapsed() > Duration::from_millis(1500),
        "the stream must outlast the migration timeout (test too slow?)"
    );
    let (status, body) = parse_response(&raw).unwrap();
    assert_eq!(status, 200);
    let mut expect: String = (0..SLOWER_CHUNKS).map(|i| format!("chunk{i}\n")).collect();
    expect.push_str(&format!("gen1:{me}"));
    assert_eq!(body, expect, "served intact by the old process");
    let new = spawner.join().unwrap();

    // Then the connection moves after all, and the old server stops.
    settle_until_finished(&mut client, &old);
    old.join().unwrap().unwrap();
    for _ in 0..2 {
        assert_eq!(client.body("/").unwrap(), format!("gen2:{new}"));
    }
    let _ = client.body("/quit");
}

/// Spawn mode: the HTTP/3 drain timeout bounds how long the old process
/// serves a connection that never rests: it is then closed (the client is
/// told, so it can reconnect at once) and the old server returns; fresh
/// connections reach the new process.
#[test]
fn spawn_closes_busy_h3_connection_at_the_drain_timeout() {
    let upgrade = Upgrade::new();
    upgrade.set_migration_timeout(Duration::from_millis(500));
    upgrade.set_h3_drain_timeout(Duration::from_millis(1500));
    let (addr, old) = start_local(&upgrade);

    let mut client = H3Client::connect(addr).unwrap();
    let (id, mut raw) = start_slower(&mut client);
    let started = Instant::now();
    let spawner = spawn_new(&upgrade, addr.port());
    let err = client
        .read(id, &mut raw, Duration::from_secs(15), |_| false)
        .unwrap_err();
    assert_eq!(err, "connection closed");
    let info = client.quic.close_info().expect("closed by the server");
    assert_eq!(info.initiator, purecrypto::quic::CloseInitiator::Peer);
    assert_eq!(info.error_code, 0x100, "H3_NO_ERROR");
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "cut at the drain timeout, before the response would have ended"
    );
    let new = spawner.join().unwrap();

    let deadline = Instant::now() + Duration::from_secs(10);
    while !old.is_finished() {
        assert!(Instant::now() < deadline, "the old server lingered");
        std::thread::sleep(Duration::from_millis(20));
    }
    old.join().unwrap().unwrap();
    assert_eq!(fetch(addr, "/").unwrap(), format!("gen2:{new}"));
    let _ = fetch(addr, "/quit");
}

/// Exec mode: an idle HTTP/3 connection survives the in-place exec — the
/// new image (same PID) imports it and answers its next request.
#[test]
fn exec_moves_idle_h3_connection() {
    let (addr, mut old) = loop {
        let port = free_udp_port();
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(role_args())
            .env(ROLE, "exec-old")
            .env(PORT, port.to_string())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        if wait_up_or_dead(addr, || child.try_wait().unwrap().is_none()) {
            break (addr, child);
        }
    };
    let pid = old.id();

    let mut client = H3Client::connect(addr).unwrap();
    assert_eq!(client.body("/").unwrap(), format!("gen1:{pid}"));
    client.settle(Duration::from_millis(100));

    let started = Instant::now();
    assert_eq!(fetch(addr, "/exec").unwrap(), "execing");
    // Wait for the new image to answer fresh connections.
    loop {
        assert!(
            started.elapsed() < Duration::from_secs(30),
            "the new image never answered"
        );
        client.settle(Duration::from_millis(100));
        if fetch(addr, "/").is_ok_and(|b| b.starts_with("gen2")) {
            break;
        }
    }
    // The exec waited for the connections to quiesce, not the deadline.
    assert!(started.elapsed() < Duration::from_secs(10), "exec lingered");

    for _ in 0..2 {
        assert_eq!(client.body("/").unwrap(), format!("gen2:{pid}"));
    }
    let _ = client.body("/quit");
    let status = old.wait().unwrap();
    assert!(status.success(), "{status}");
}
