//! End-to-end seamless-upgrade tests for the less travelled handover paths:
//! connections of an ACME-routed TLS listener, and of the plain-HTTP redirect
//! listener (`Server::http_redirect`).
//!
//! As in `tests/upgrade.rs`, the test binary doubles as the server processes:
//! when `HTTPSD_TEST_ROLE` is set, `role_entry` turns into the requested server
//! role; the parent test drives it as a client.
#![cfg(all(unix, feature = "upgrade", feature = "rt-threadpool"))]

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use httpsd::upgrade::Upgrade;
use httpsd::{Request, Response, Server};

const ROLE: &str = "HTTPSD_TEST_ROLE";
/// The main listener's port.
const PORT: &str = "HTTPSD_TEST_PORT";
/// The redirect listener's port (redirect servers).
const HTTP_PORT: &str = "HTTPSD_TEST_HTTP_PORT";
/// The IP the servers bind.
const IP: &str = "HTTPSD_TEST_IP";
/// `acme` or `redirect`.
const KIND: &str = "HTTPSD_TEST_KIND";
/// ACME servers: the certificate store directory.
const DIR: &str = "HTTPSD_TEST_DIR";
/// Redirect servers: `1` serves content over HTTP (`allow_http`).
const ALLOW: &str = "HTTPSD_TEST_ALLOW_HTTP";
/// The migration timeout in milliseconds (unset or `0`: the default).
const MIGRATION_MS: &str = "HTTPSD_TEST_MIGRATION_MS";
/// The host the ACME store holds a certificate for.
#[cfg(feature = "acme")]
const HOST: &str = "upgrade.test";
/// Chunks (100 ms apart) of the `/slow` streaming response.
const SLOW_CHUNKS: usize = 20;

fn free_port(ip: IpAddr) -> u16 {
    std::net::TcpListener::bind((ip, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Arguments that make a re-run of this test binary execute only `role_entry`.
fn role_args() -> [&'static str; 4] {
    ["--exact", "role_entry", "--nocapture", "--test-threads=1"]
}

/// What a server process serves; passed to child roles through the
/// environment.
#[derive(Clone)]
struct Setup {
    kind: &'static str,
    ip: IpAddr,
    port: u16,
    http_port: u16,
    dir: String,
    allow_http: bool,
    /// The servers' migration timeout in milliseconds (`0`: the default).
    migration_ms: u64,
}

impl Setup {
    fn from_env() -> Setup {
        let var = |k| std::env::var(k).unwrap_or_default();
        Setup {
            kind: match var(KIND).as_str() {
                "acme" => "acme",
                "redirect" => "redirect",
                other => panic!("unknown kind {other:?}"),
            },
            ip: var(IP).parse().unwrap(),
            port: var(PORT).parse().unwrap(),
            http_port: var(HTTP_PORT).parse().unwrap_or(0),
            dir: var(DIR),
            allow_http: var(ALLOW) == "1",
            migration_ms: var(MIGRATION_MS).parse().unwrap_or(0),
        }
    }

    fn command(&self, role: &str) -> Command {
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.args(role_args())
            .env(ROLE, role)
            .env(KIND, self.kind)
            .env(IP, self.ip.to_string())
            .env(PORT, self.port.to_string())
            .env(HTTP_PORT, self.http_port.to_string())
            .env(DIR, &self.dir)
            .env(ALLOW, if self.allow_http { "1" } else { "" })
            .env(MIGRATION_MS, self.migration_ms.to_string())
            .stdout(Stdio::null());
        cmd
    }

    fn main_addr(&self) -> SocketAddr {
        (self.ip, self.port).into()
    }

    fn http_addr(&self) -> SocketAddr {
        (self.ip, self.http_port).into()
    }

    /// One request to the main listener on a fresh connection.
    fn fetch(&self, path: &str) -> std::io::Result<String> {
        let mut conn = match self.kind {
            #[cfg(feature = "acme")]
            "acme" => KeepAlive::connect(self.main_addr(), Tls::new(HOST, b"http/1.1"))?,
            _ => KeepAlive::connect(self.main_addr(), None)?,
        };
        conn.request(path)
    }
}

/// A server answering `<generation>:<pid>` (also its `Server` header, which
/// identifies the process on redirect responses), `/quit` exits the process,
/// `/exec` (old exec-mode role) triggers an in-place handover, and `/slow`
/// streams a chunked body over ~2 s, ending with `<generation>:<pid>`.
fn serve(generation: &'static str, setup: &Setup, upgrade: Upgrade) -> httpsd::Result<()> {
    if setup.migration_ms > 0 {
        upgrade.set_migration_timeout(Duration::from_millis(setup.migration_ms));
    }
    let u = upgrade.clone();
    let me = format!("{generation}:{}", std::process::id());
    let server = Server::bind((setup.ip, setup.port))?
        .workers(4)
        .server_name(Some(me.clone()));
    let server = match setup.kind {
        #[cfg(feature = "acme")]
        "acme" => {
            let mut cfg = httpsd::acme::AcmeConfig::default();
            cfg.cert_dir = Some(setup.dir.clone().into());
            cfg.host_whitelist = Some([HOST.to_owned()].into_iter().collect());
            // `accept_tos` stays off: nothing may ever be issued.
            server.acme(httpsd::acme::AcmeManager::new(cfg)?)
        }
        "redirect" => server
            .http_redirect((setup.ip, setup.http_port))?
            .allow_http(setup.allow_http),
        other => panic!("unsupported kind {other}"),
    };
    server
        .handler(move |req: &Request| match req.path() {
            "/slow" => {
                let (tx, body) = httpsd::Body::channel();
                let me = me.clone();
                std::thread::spawn(move || {
                    for i in 0..SLOW_CHUNKS {
                        std::thread::sleep(Duration::from_millis(100));
                        if tx.send(format!("chunk{i}\n")).is_err() {
                            return;
                        }
                    }
                    let _ = tx.send(me);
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
                        // The rest of the setup is inherited.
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
            _ => Response::text(me.clone()),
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
    let setup = Setup::from_env();
    let upgrade = Upgrade::from_env().unwrap();
    let generation = match role.as_str() {
        "spawn-new" | "exec-new" => {
            assert!(upgrade.is_upgraded(), "{role} must inherit the sockets");
            "gen2"
        }
        "exec-old" => "gen1",
        other => panic!("unknown role {other}"),
    };
    serve(generation, &setup, upgrade).unwrap();
    // A handed-over (spawn) server returns once drained; keep the process from
    // reporting success to nobody.
    std::process::exit(0);
}

/// Wait until the server answers on its main listener (startup only). `alive`
/// reports whether it is still starting; `false` (e.g. a bind failed) makes
/// this return `false` at once.
fn wait_up_or_dead(setup: &Setup, mut alive: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + Duration::from_secs(20);
    while setup.fetch("/").is_err() {
        if !alive() {
            return false;
        }
        assert!(Instant::now() < deadline, "server never came up");
        std::thread::sleep(Duration::from_millis(20));
    }
    true
}

/// Pick free port(s) for `setup` (the redirect one too, when it has one).
fn pick_ports(setup: &mut Setup) {
    setup.port = free_port(setup.ip);
    if setup.kind == "redirect" {
        setup.http_port = free_port(setup.ip);
    }
}

/// Start an in-process old server (spawn mode) on free ports and wait for it.
/// Other tests' clients use ephemeral ports too, so a just-freed port can be
/// taken before the server binds it: retry on other ports when that happens.
fn start_local(
    setup: &mut Setup,
    upgrade: &Upgrade,
) -> std::thread::JoinHandle<httpsd::Result<()>> {
    loop {
        pick_ports(setup);
        let (s, u) = (setup.clone(), upgrade.clone());
        let handle = std::thread::spawn(move || serve("gen1", &s, u));
        if wait_up_or_dead(setup, || !handle.is_finished()) {
            return handle;
        }
    }
}

/// Start the old exec-mode server process, as in [`start_local`].
fn start_exec_old(setup: &mut Setup) -> Child {
    loop {
        pick_ports(setup);
        let mut child = setup
            .command("exec-old")
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        if wait_up_or_dead(setup, || child.try_wait().unwrap().is_none()) {
            return child;
        }
    }
}

fn wait_for_generation(setup: &Setup, generation: &str) {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if let Ok(body) = setup.fetch("/")
            && body.starts_with(generation)
        {
            return;
        }
        assert!(Instant::now() < deadline, "{generation} never took over");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Spawn the new process alongside the in-process old server; its PID.
fn spawn_new(setup: &Setup, upgrade: &Upgrade) -> u32 {
    upgrade.set_probation(Duration::ZERO);
    let pid = Arc::new(std::sync::Mutex::new(0));
    let slot = Arc::clone(&pid);
    upgrade
        .spawn_with(|env| {
            let child = setup.command("spawn-new").envs(env).spawn()?;
            *slot.lock().unwrap() = child.id();
            Ok::<_, std::io::Error>(child)
        })
        .unwrap();
    *pid.lock().unwrap()
}

/// Kills server process `pid` if the test fails, so that no orphan server is
/// left behind (holding the test harness's output open).
struct Reaper(u32);

impl Drop for Reaper {
    fn drop(&mut self) {
        if std::thread::panicking() {
            let _ = Command::new("kill")
                .args(["-9", &self.0.to_string()])
                .status();
        }
    }
}

/// The body `/slow` ends with, for `generation` served by `pid`.
fn slow_body(generation: &str, pid: u32) -> String {
    let mut s: String = (0..SLOW_CHUNKS).map(|i| format!("chunk{i}\n")).collect();
    s.push_str(&format!("{generation}:{pid}"));
    s
}

// --- client ------------------------------------------------------------------

/// TLS client settings: SNI and the single ALPN protocol offered.
#[cfg(feature = "acme")]
struct Tls {
    sni: &'static str,
    alpn: &'static [u8],
}

#[cfg(feature = "acme")]
impl Tls {
    fn new(sni: &'static str, alpn: &'static [u8]) -> Option<Tls> {
        Some(Tls { sni, alpn })
    }
}

#[cfg(not(feature = "acme"))]
enum Tls {}

/// A persistent HTTP/1.1 client connection, plain or TLS (purecrypto client
/// that trusts any certificate: test only).
struct KeepAlive {
    sock: TcpStream,
    #[cfg(feature = "acme")]
    tls: Option<purecrypto::tls::Connection>,
    /// Received plaintext not yet consumed.
    buf: Vec<u8>,
}

#[cfg(feature = "acme")]
fn tls_err(e: purecrypto::tls::Error) -> std::io::Error {
    std::io::Error::other(format!("tls: {e:?}"))
}

impl KeepAlive {
    fn connect(addr: SocketAddr, tls: Option<Tls>) -> std::io::Result<KeepAlive> {
        let sock = TcpStream::connect_timeout(&addr, Duration::from_secs(5))?;
        sock.set_read_timeout(Some(Duration::from_secs(20)))?;
        #[cfg_attr(not(feature = "acme"), allow(unused_mut))]
        let mut conn = KeepAlive {
            sock,
            #[cfg(feature = "acme")]
            tls: None,
            buf: Vec::new(),
        };
        if let Some(tls) = tls {
            #[cfg(feature = "acme")]
            conn.handshake(&tls)?;
            #[cfg(not(feature = "acme"))]
            match tls {}
        }
        Ok(conn)
    }

    #[cfg(feature = "acme")]
    fn handshake(&mut self, settings: &Tls) -> std::io::Result<()> {
        use purecrypto::rng::OsRng;
        use purecrypto::tls::{Config, Connection};
        let cfg = Config::builder()
            .rng(Arc::new(OsRng))
            .tls_only()
            .verify_certificates(false)
            .server_name(settings.sni)
            .alpn(vec![settings.alpn.to_vec()])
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
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "closed during the TLS handshake",
                ));
            }
            feed_all(&mut tls, &tmp[..n])?;
        }
        self.tls = Some(tls);
        Ok(())
    }

    /// The server's leaf certificate (DER).
    #[cfg(feature = "acme")]
    fn peer_leaf(&self) -> Vec<u8> {
        self.tls.as_ref().unwrap().peer_certificates()[0].clone()
    }

    fn send(&mut self, data: &[u8]) -> std::io::Result<()> {
        #[cfg(feature = "acme")]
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
        #[cfg(feature = "acme")]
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

    /// Read a response head, whatever its status.
    fn read_any_head(&mut self) -> std::io::Result<String> {
        Ok(String::from_utf8_lossy(&self.take_until(b"\r\n\r\n")?).into_owned())
    }

    /// Read a response head; fails unless it is a `200`.
    fn read_head(&mut self) -> std::io::Result<String> {
        let head = self.read_any_head()?;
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
            let len = header(&lower, "content-length")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            body = self.take(len)?;
        }
        Ok(String::from_utf8_lossy(&body).into_owned())
    }

    fn send_get(&mut self, path: &str) -> std::io::Result<()> {
        self.send(format!("GET {path} HTTP/1.1\r\nHost: t\r\n\r\n").as_bytes())
    }

    /// One keep-alive request expecting a `200`; returns the body.
    fn request(&mut self, path: &str) -> std::io::Result<String> {
        self.send_get(path)?;
        let head = self.read_head()?;
        self.read_body(&head)
    }

    /// One keep-alive request, whatever the status; returns the head.
    fn request_head(&mut self, path: &str) -> std::io::Result<String> {
        self.send_get(path)?;
        let head = self.read_any_head()?;
        self.read_body(&head)?;
        Ok(head)
    }
}

/// The value of header `name` (lowercase) in a lowercased response head.
fn header<'a>(lower_head: &'a str, name: &str) -> Option<&'a str> {
    lower_head.lines().find_map(|l| {
        l.strip_prefix(name)
            .and_then(|r| r.strip_prefix(':'))
            .map(str::trim)
    })
}

#[cfg(feature = "acme")]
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

// --- ACME-routed TLS ---------------------------------------------------------

/// A local non-loopback address of this machine, if it has one. Loopback
/// clients always get the ACME manager's self-signed fallback, so exercising
/// the stored-certificate path needs a client that is not on loopback. (A UDP
/// `connect` only picks the source address; nothing is sent.)
#[cfg(feature = "acme")]
fn non_loopback_ip() -> Option<IpAddr> {
    let s = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    s.connect("192.0.2.1:9").ok()?;
    let ip = s.local_addr().ok()?.ip();
    (!ip.is_loopback() && !ip.is_unspecified()).then_some(ip)
}

/// A fresh ACME store directory holding a valid (self-signed) certificate for
/// [`HOST`], laid out like `acme::store` does; returns it and the leaf DER.
#[cfg(feature = "acme")]
fn acme_store() -> (String, Vec<u8>) {
    use purecrypto::ec::{BoxedEcdsaPrivateKey, CurveId};
    use purecrypto::rng::OsRng;
    use purecrypto::x509::{AnyPrivateKey, Certificate, DistinguishedName, Time, Validity};
    use std::sync::atomic::{AtomicUsize, Ordering};
    static N: AtomicUsize = AtomicUsize::new(0);

    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "upgrade-acme-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let host_dir = dir.join("certs").join(HOST);
    std::fs::create_dir_all(&host_dir).unwrap();
    let key = BoxedEcdsaPrivateKey::generate(CurveId::P256, &mut OsRng);
    let key_pem = key.to_sec1_pem();
    let validity = Validity::new(
        Time::utc(2020, 1, 1, 0, 0, 0),
        Time::utc(2040, 1, 1, 0, 0, 0),
    );
    let cert = Certificate::self_signed_with_sans(
        &AnyPrivateKey::Ecdsa(key),
        &DistinguishedName::common_name(HOST),
        &validity,
        7,
        false,
        &[HOST],
    )
    .unwrap();
    std::fs::write(host_dir.join("fullchain.pem"), cert.to_pem()).unwrap();
    std::fs::write(host_dir.join("key.pem"), key_pem).unwrap();
    (dir.to_str().unwrap().to_owned(), cert.to_der().to_vec())
}

/// Try a TLS-ALPN-01 (`acme-tls/1`) handshake. No challenge is pending, so
/// the server must refuse it; it never gets a session to migrate.
#[cfg(feature = "acme")]
fn assert_acme_tls_refused(setup: &Setup) {
    match KeepAlive::connect(setup.main_addr(), Tls::new(HOST, b"acme-tls/1")) {
        Ok(_) => panic!("an acme-tls/1 connection was served with no challenge pending"),
        Err(e) => assert!(
            matches!(
                e.kind(),
                std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::BrokenPipe
            ),
            "{e}"
        ),
    }
}

/// Handover of an ACME-routed TLS listener (spawn or exec): an open keep-alive
/// connection under the stored certificate moves to the new process, which
/// picks the certificate up from disk to resume it; `acme-tls/1` connections
/// are refused throughout and do not disturb the handover.
#[cfg(feature = "acme")]
fn acme_handover(exec: bool) {
    let Some(ip) = non_loopback_ip() else {
        eprintln!("skipped: no non-loopback address to reach the server from");
        return;
    };
    let (dir, leaf) = acme_store();
    let mut setup = Setup {
        kind: "acme",
        ip,
        port: 0,
        http_port: 0,
        dir: dir.clone(),
        allow_http: false,
        migration_ms: 0,
    };
    let upgrade = Upgrade::new();
    let (old, mut old_child) = if exec {
        (None, Some(start_exec_old(&mut setup)))
    } else {
        (Some(start_local(&mut setup, &upgrade)), None)
    };
    let old_pid = old_child.as_ref().map_or(std::process::id(), Child::id);
    let _reap_old = old_child.as_ref().map(|c| Reaper(c.id()));

    let mut conn = KeepAlive::connect(setup.main_addr(), Tls::new(HOST, b"http/1.1")).unwrap();
    assert_eq!(conn.peer_leaf(), leaf, "not the stored certificate");
    assert_eq!(conn.request("/").unwrap(), format!("gen1:{old_pid}"));
    assert_acme_tls_refused(&setup);

    // Keep knocking with acme-tls/1 while the handover runs.
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let knocker = {
        let (setup, stop) = (setup.clone(), Arc::clone(&stop));
        std::thread::spawn(move || {
            while !stop.load(std::sync::atomic::Ordering::SeqCst) {
                assert_acme_tls_refused(&setup);
                std::thread::sleep(Duration::from_millis(5));
            }
        })
    };

    let (new_pid, _reap_new) = if exec {
        assert_eq!(setup.fetch("/exec").unwrap(), "execing");
        wait_for_generation(&setup, "gen2");
        (old_pid, None)
    } else {
        let pid = spawn_new(&setup, &upgrade);
        let reap = Reaper(pid);
        old.unwrap().join().unwrap().unwrap();
        (pid, Some(reap))
    };
    stop.store(true, std::sync::atomic::Ordering::SeqCst);
    knocker.join().unwrap();

    // Same TCP and TLS connection, now served by the new process.
    for _ in 0..2 {
        assert_eq!(conn.request("/").unwrap(), format!("gen2:{new_pid}"));
    }
    // The new process serves the stored certificate to new connections too.
    let mut fresh = KeepAlive::connect(setup.main_addr(), Tls::new(HOST, b"http/1.1")).unwrap();
    assert_eq!(fresh.peer_leaf(), leaf);
    assert_eq!(fresh.request("/").unwrap(), format!("gen2:{new_pid}"));
    assert_acme_tls_refused(&setup);

    let _ = setup.fetch("/quit");
    if let Some(child) = &mut old_child {
        let status = child.wait().unwrap();
        assert!(status.success(), "{status}");
    }
    let _ = std::fs::remove_dir_all(dir);
}

#[cfg(feature = "acme")]
#[test]
fn acme_spawn_moves_open_tls_connection() {
    acme_handover(false);
}

#[cfg(feature = "acme")]
#[test]
fn acme_exec_moves_open_tls_connection() {
    acme_handover(true);
}

/// Exec mode: a client that connected to the ACME listener but never sends
/// its ClientHello does not hold the exec back past the migration deadline
/// (it used to, for the whole 10 s ClientHello deadline). Having no TLS state
/// to hand over, it is closed at the deadline.
#[cfg(feature = "acme")]
#[test]
fn acme_exec_not_delayed_by_silent_connection() {
    let (dir, _) = acme_store();
    let mut setup = Setup {
        kind: "acme",
        ip: IpAddr::from([127, 0, 0, 1]),
        port: 0,
        http_port: 0,
        dir: dir.clone(),
        allow_http: false,
        migration_ms: 1000,
    };
    let mut old = start_exec_old(&mut setup);
    let pid = old.id();
    let _reap = Reaper(pid);

    let mut silent =
        TcpStream::connect_timeout(&setup.main_addr(), Duration::from_secs(5)).unwrap();
    silent
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    // Let a worker take it and start waiting for its ClientHello.
    std::thread::sleep(Duration::from_millis(200));

    let started = Instant::now();
    assert_eq!(setup.fetch("/exec").unwrap(), "execing");
    wait_for_generation(&setup, "gen2");
    let took = started.elapsed();
    assert!(took < Duration::from_secs(6), "exec delayed: {took:?}");

    // The silent connection was closed, not left open.
    match silent.read(&mut [0u8; 16]) {
        Ok(0) => {}
        Ok(n) => panic!("{n} unexpected bytes"),
        Err(e) => assert_eq!(e.kind(), std::io::ErrorKind::ConnectionReset, "{e}"),
    }

    let _ = setup.fetch("/quit");
    let status = old.wait().unwrap();
    assert!(status.success(), "{status}");
    let _ = std::fs::remove_dir_all(dir);
}

// --- redirect listener -------------------------------------------------------

fn redirect_setup(allow_http: bool) -> Setup {
    Setup {
        kind: "redirect",
        ip: IpAddr::from([127, 0, 0, 1]),
        port: 0,
        http_port: 0,
        dir: String::new(),
        allow_http,
        migration_ms: 0,
    }
}

/// Assert `head` is the redirect listener's `308` to HTTPS, sent by `server`.
fn assert_redirect(head: &str, server: &str) {
    let lower = head.to_ascii_lowercase();
    assert!(head.starts_with("HTTP/1.1 308"), "{head}");
    assert_eq!(header(&lower, "location"), Some("https://t/r"), "{head}");
    assert_eq!(
        header(&lower, "server"),
        Some(server.to_ascii_lowercase().as_str()),
        "{head}"
    );
}

/// Spawn mode: a keep-alive connection to the redirect listener (redirecting
/// to HTTPS) is answered by the new process once the old one has stopped.
#[test]
fn redirect_spawn_moves_open_connection() {
    let mut setup = redirect_setup(false);
    let upgrade = Upgrade::new();
    let old = start_local(&mut setup, &upgrade);
    let me = format!("gen1:{}", std::process::id());

    let mut conn = KeepAlive::connect(setup.http_addr(), None).unwrap();
    assert_redirect(&conn.request_head("/r").unwrap(), &me);

    let new = spawn_new(&setup, &upgrade);
    let _reap = Reaper(new);
    old.join().unwrap().unwrap();

    // The old server's run returned only once the connection had moved: it
    // is now served by the new process.
    for _ in 0..2 {
        assert_redirect(&conn.request_head("/r").unwrap(), &format!("gen2:{new}"));
    }
    let _ = setup.fetch("/quit");
}

/// Exec mode, with content over HTTP: an idle keep-alive connection to the
/// redirect listener, and one busy streaming a response when the exec is
/// requested, both survive it. The exec waits for the busy one to finish and
/// be handed over rather than cutting it.
#[test]
fn redirect_exec_moves_open_and_busy_connections() {
    let mut setup = redirect_setup(true);
    let mut old = start_exec_old(&mut setup);
    let pid = old.id();
    let _reap = Reaper(pid);

    let mut idle = KeepAlive::connect(setup.http_addr(), None).unwrap();
    assert_eq!(idle.request("/").unwrap(), format!("gen1:{pid}"));
    let mut busy = KeepAlive::connect(setup.http_addr(), None).unwrap();
    busy.send_get("/slow").unwrap();
    let slow_head = busy.read_head().unwrap();

    let started = Instant::now();
    assert_eq!(setup.fetch("/exec").unwrap(), "execing");
    assert_eq!(busy.read_body(&slow_head).unwrap(), slow_body("gen1", pid));
    wait_for_generation(&setup, "gen2");
    assert!(started.elapsed() < Duration::from_secs(15), "exec lingered");

    for _ in 0..2 {
        assert_eq!(idle.request("/").unwrap(), format!("gen2:{pid}"));
        assert_eq!(busy.request("/").unwrap(), format!("gen2:{pid}"));
    }
    let _ = setup.fetch("/quit");
    let status = old.wait().unwrap();
    assert!(status.success(), "{status}");
}

/// Exec mode, redirecting: an idle redirect connection opened just before
/// the exec (so it may not have reached a handover tick yet) is never cut.
#[test]
fn redirect_exec_moves_fresh_idle_connection() {
    let mut setup = redirect_setup(false);
    let mut old = start_exec_old(&mut setup);
    let pid = old.id();
    let _reap = Reaper(pid);

    let mut conn = KeepAlive::connect(setup.http_addr(), None).unwrap();
    assert_redirect(&conn.request_head("/r").unwrap(), &format!("gen1:{pid}"));
    assert_eq!(setup.fetch("/exec").unwrap(), "execing");
    wait_for_generation(&setup, "gen2");
    for _ in 0..2 {
        assert_redirect(&conn.request_head("/r").unwrap(), &format!("gen2:{pid}"));
    }
    let _ = setup.fetch("/quit");
    let status = old.wait().unwrap();
    assert!(status.success(), "{status}");
}
