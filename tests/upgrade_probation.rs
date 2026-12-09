//! End-to-end tests of the spawn-mode probation: a new process that fails
//! shortly after taking over is rolled back — the old process, which kept
//! its connections and sockets, resumes serving — while a healthy one takes
//! over for good once the probation is over.
//!
//! As in `tests/upgrade.rs`, the test binary doubles as the new server
//! process: when `HTTPSD_TEST_ROLE` is set, the `role_entry` test turns into
//! it. The old server runs in the test process itself.
#![cfg(all(unix, feature = "upgrade", feature = "rt-threadpool"))]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use httpsd::upgrade::Upgrade;
use httpsd::{Request, Response, Server};

const ROLE: &str = "HTTPSD_TEST_ROLE";
const PORT: &str = "HTTPSD_TEST_PORT";
/// The new process exits with status 3 this many milliseconds after start.
const CRASH_MS: &str = "HTTPSD_TEST_CRASH_MS";
/// The new process gives up (`Upgrade::abort`) this many milliseconds after
/// start, then waits to be stopped.
const ABORT_MS: &str = "HTTPSD_TEST_ABORT_MS";
/// `1`: the new process answers `/health` with `503`.
const SICK: &str = "HTTPSD_TEST_SICK";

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

/// The new-process command for `role` on `port`, with `env` (test knobs).
fn new_process(role: &str, port: u16, knobs: &[(&str, String)]) -> Command {
    let mut cmd = Command::new(std::env::current_exe().unwrap());
    cmd.args(role_args())
        .env(ROLE, role)
        .env(PORT, port.to_string())
        .stdout(Stdio::null());
    for (k, v) in knobs {
        cmd.env(k, v);
    }
    cmd
}

/// Whether process `pid` still exists.
fn alive(pid: u32) -> bool {
    Command::new("kill")
        .args(["-0", &pid.to_string()])
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// One request on a fresh connection; returns the body (an error unless 200).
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

/// A plain HTTP/1.1 keep-alive connection.
struct KeepAlive {
    sock: TcpStream,
    buf: Vec<u8>,
}

impl KeepAlive {
    fn connect(addr: SocketAddr) -> KeepAlive {
        let sock = TcpStream::connect_timeout(&addr, Duration::from_secs(5)).unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        KeepAlive {
            sock,
            buf: Vec::new(),
        }
    }

    /// One request on the connection; returns the body.
    fn request(&mut self, path: &str) -> std::io::Result<String> {
        write!(self.sock, "GET {path} HTTP/1.1\r\nHost: t\r\n\r\n")?;
        let end = loop {
            if let Some(p) = self.buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break p + 4;
            }
            self.read_more()?;
        };
        let head = String::from_utf8_lossy(&self.buf[..end]).to_ascii_lowercase();
        if !head.starts_with("http/1.1 200") {
            return Err(std::io::Error::other(format!("unexpected status: {head}")));
        }
        let len: usize = head
            .lines()
            .find_map(|l| l.strip_prefix("content-length:"))
            .and_then(|v| v.trim().parse().ok())
            .ok_or_else(|| std::io::Error::other("no content-length"))?;
        while self.buf.len() < end + len {
            self.read_more()?;
        }
        let body = String::from_utf8_lossy(&self.buf[end..end + len]).into_owned();
        self.buf.drain(..end + len);
        Ok(body)
    }

    fn read_more(&mut self) -> std::io::Result<()> {
        let mut tmp = [0u8; 4096];
        let n = self.sock.read(&mut tmp)?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "connection closed",
            ));
        }
        self.buf.extend_from_slice(&tmp[..n]);
        Ok(())
    }
}

/// A TCP server answering `<generation>:<pid>`; `/health` is `200` unless
/// `sick`; `/quit` exits the process.
fn serve(generation: &'static str, port: u16, upgrade: Upgrade, sick: bool) -> httpsd::Result<()> {
    server(generation, port, upgrade, sick)?.run()
}

/// The server [`serve`] runs.
fn server(
    generation: &'static str,
    port: u16,
    upgrade: Upgrade,
    sick: bool,
) -> httpsd::Result<Server> {
    Ok(Server::bind(("127.0.0.1", port))?
        .workers(4)
        .handler(move |req: &Request| match req.path() {
            "/health" if sick => Response::status(httpsd::StatusCode::SERVICE_UNAVAILABLE),
            "/health" => Response::text("ok"),
            "/quit" => {
                std::thread::spawn(|| {
                    std::thread::sleep(Duration::from_millis(50));
                    std::process::exit(0);
                });
                Response::text("bye")
            }
            _ => Response::text(format!("{generation}:{}", std::process::id())),
        })
        .upgrade(upgrade))
}

/// Not a test of its own: the body of the new server process.
#[test]
fn role_entry() {
    let Ok(role) = std::env::var(ROLE) else {
        return;
    };
    let port: u16 = std::env::var(PORT).unwrap().parse().unwrap();
    let upgrade = Upgrade::from_env().unwrap();
    assert!(
        upgrade.is_upgraded(),
        "the new process must inherit the sockets"
    );
    let ms = |var| std::env::var(var).ok().and_then(|v| v.parse::<u64>().ok());
    if let Some(ms) = ms(CRASH_MS) {
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(ms));
            std::process::exit(3);
        });
    }
    if let Some(ms) = ms(ABORT_MS) {
        let upgrade = upgrade.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(ms));
            upgrade.abort("startup check failed").unwrap();
        });
    }
    let sick = std::env::var(SICK).is_ok_and(|v| v == "1");
    match role.as_str() {
        "tcp" => serve("gen2", port, upgrade, sick).unwrap(),
        #[cfg(feature = "h3")]
        "h3" => h3::serve_h3("gen2", port, upgrade).unwrap(),
        other => panic!("unknown role {other}"),
    }
    std::process::exit(0);
}

/// Start the old server in this process on a free port and wait for it.
fn start_old(upgrade: &Upgrade) -> (SocketAddr, std::thread::JoinHandle<httpsd::Result<()>>) {
    start_old_on(upgrade, Server::run)
}

/// [`start_old`] on the runtime `run` drives.
fn start_old_on(
    upgrade: &Upgrade,
    run: fn(Server) -> httpsd::Result<()>,
) -> (SocketAddr, std::thread::JoinHandle<httpsd::Result<()>>) {
    loop {
        let port = free_port();
        let u = upgrade.clone();
        let handle = std::thread::spawn(move || run(server("gen1", port, u, false)?));
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            if get(addr, "/").is_ok() {
                return (addr, handle);
            }
            if handle.is_finished() {
                break; // the port was taken meanwhile: try another
            }
            assert!(Instant::now() < deadline, "server never came up");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

/// What a client hammering fresh connections saw, in order.
type Outcomes = Vec<(Instant, Result<String, String>)>;

/// Hammer `addr` with fresh connections until `stop`; record every outcome.
fn client_loop(addr: SocketAddr, stop: Arc<AtomicBool>) -> std::thread::JoinHandle<Outcomes> {
    std::thread::spawn(move || {
        let mut seen = Vec::new();
        while !stop.load(Ordering::SeqCst) {
            let outcome = get(addr, "/").map_err(|e| e.to_string());
            seen.push((Instant::now(), outcome));
            std::thread::sleep(Duration::from_millis(2));
        }
        seen
    })
}

/// A healthy new process after a rollback: the upgrade goes through.
fn upgrade_for_good(upgrade: &Upgrade, addr: SocketAddr, keep: &mut KeepAlive) {
    upgrade.set_probation(Duration::from_millis(300));
    let mut pid = 0;
    upgrade
        .spawn_with(|env| {
            let child = new_process("tcp", addr.port(), &[]).envs(env).spawn()?;
            pid = child.id();
            Ok::<_, std::io::Error>(child)
        })
        .unwrap();
    // Fresh connections and, once moved, the kept one reach the new process.
    assert_eq!(get(addr, "/").unwrap(), format!("gen2:{pid}"));
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let body = keep.request("/").unwrap();
        if body == format!("gen2:{pid}") {
            break;
        }
        assert_eq!(body, format!("gen1:{}", std::process::id()));
        assert!(Instant::now() < deadline, "the kept connection never moved");
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = get(addr, "/quit");
}

/// The new process crashes half a second after taking over: the old one
/// resumes at once, its open connections untouched, `spawn_with` fails, and
/// a later upgrade still works.
#[test]
fn crash_during_probation_rolls_back() {
    let upgrade = Upgrade::new();
    upgrade.set_probation(Duration::from_secs(10));
    let (addr, old) = start_old(&upgrade);
    let me = format!("gen1:{}", std::process::id());
    let mut keep = KeepAlive::connect(addr);
    assert_eq!(keep.request("/").unwrap(), me);

    let stop = Arc::new(AtomicBool::new(false));
    let client = client_loop(addr, Arc::clone(&stop));
    // Meanwhile, the kept connection is still served by this process.
    let during = std::thread::spawn({
        let me = me.clone();
        move || {
            std::thread::sleep(Duration::from_millis(250));
            assert_eq!(keep.request("/").unwrap(), me);
            keep
        }
    });
    std::thread::sleep(Duration::from_millis(100));

    let started = Instant::now();
    let mut pid = 0;
    let err = upgrade
        .spawn_with(|env| {
            let child = new_process("tcp", addr.port(), &[(CRASH_MS, "500".into())])
                .envs(env)
                .spawn()?;
            pid = child.id();
            Ok::<_, std::io::Error>(child)
        })
        .unwrap_err();
    let returned = Instant::now();
    let msg = err.to_string();
    assert!(
        msg.contains("probation") && msg.contains("rolled back"),
        "{msg}"
    );
    assert!(msg.contains("exit status: 3"), "{msg}");
    assert!(
        returned - started < Duration::from_secs(5),
        "the crash was noticed late"
    );
    // Answering again, from this process.
    assert_eq!(get(addr, "/").unwrap(), me);
    std::thread::sleep(Duration::from_millis(200));
    stop.store(true, Ordering::SeqCst);
    let seen = client.join().unwrap();
    let mut keep = during.join().unwrap();

    let new = format!("gen2:{pid}");
    let served_new: Vec<Instant> = seen
        .iter()
        .filter(|(_, o)| o.as_deref() == Ok(new.as_str()))
        .map(|(t, _)| *t)
        .collect();
    assert!(!served_new.is_empty(), "the new process took no connection");
    // This process accepted none while the new one was on probation.
    let (first_new, last_new) = (served_new[0], *served_new.last().unwrap());
    assert!(
        !seen
            .iter()
            .any(|(t, o)| (first_new..=last_new).contains(t) && o.as_deref() == Ok(me.as_str())),
        "the old process accepted during the probation"
    );
    let failures: Vec<&(Instant, Result<String, String>)> =
        seen.iter().filter(|(_, o)| o.is_err()).collect();
    // A sequential client has one connection in flight: at most the one the
    // dying process had accepted fails (two if it crashed mid-accept).
    assert!(failures.len() <= 2, "too many failures: {failures:?}");
    let first_old_again = seen
        .iter()
        .find(|(t, o)| *t > last_new && o.as_deref() == Ok(me.as_str()))
        .map(|(t, _)| *t)
        .expect("the old process never answered again");
    assert!(
        first_old_again - last_new < Duration::from_secs(1),
        "the old process took {:?} to resume",
        first_old_again - last_new
    );
    // Nothing reached the new process once the rollback was over.
    assert!(served_new.iter().all(|t| *t < returned));
    // The connection the old process kept was never disturbed.
    assert_eq!(keep.request("/").unwrap(), me);
    assert!(!old.is_finished());

    upgrade_for_good(&upgrade, addr, &mut keep);
    old.join().unwrap().unwrap();
}

/// The same crash, with the old server on an event-loop runtime (`run`):
/// it pauses accepting, then resumes, without disturbing its connections.
#[cfg(any(feature = "rt-mio", feature = "rt-tokio"))]
fn crash_rolls_back_on(run: fn(Server) -> httpsd::Result<()>) {
    let upgrade = Upgrade::new();
    upgrade.set_probation(Duration::from_secs(10));
    let (addr, old) = start_old_on(&upgrade, run);
    let me = format!("gen1:{}", std::process::id());
    let mut keep = KeepAlive::connect(addr);
    assert_eq!(keep.request("/").unwrap(), me);

    let served_new = Arc::new(AtomicBool::new(false));
    let prober = std::thread::spawn({
        let served_new = Arc::clone(&served_new);
        move || {
            // New connections go to the new process during its probation...
            let deadline = Instant::now() + Duration::from_secs(5);
            while Instant::now() < deadline {
                if get(addr, "/").is_ok_and(|b| b.starts_with("gen2:")) {
                    // All of them once this process paused: the new one
                    // answers before it reports ready (and this process
                    // pauses), so a few early ones may still land here —
                    // but then a long run goes to the new process only.
                    let mut in_a_row = 0;
                    let until = Instant::now() + Duration::from_secs(2);
                    while in_a_row < 20 {
                        assert!(Instant::now() < until, "this process kept accepting");
                        let body = get(addr, "/").unwrap();
                        in_a_row = if body.starts_with("gen2:") {
                            in_a_row + 1
                        } else {
                            0
                        };
                    }
                    served_new.store(true, Ordering::SeqCst);
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            // ... while the kept one stays with this process.
            assert_eq!(
                keep.request("/").unwrap(),
                format!("gen1:{}", std::process::id())
            );
            keep
        }
    });
    let err = upgrade
        .spawn_with(|env| {
            // Alive long enough for the prober's run of answers even on a
            // slow machine (startup can take most of a second).
            new_process("tcp", addr.port(), &[(CRASH_MS, "3000".into())])
                .envs(env)
                .spawn()
        })
        .unwrap_err();
    assert!(err.to_string().contains("probation"), "{err}");
    let resumed = Instant::now();
    loop {
        if get(addr, "/").is_ok_and(|b| b == me) {
            break;
        }
        assert!(resumed.elapsed() < Duration::from_secs(1), "never resumed");
    }
    let mut keep = prober.join().unwrap();
    assert!(
        served_new.load(Ordering::SeqCst),
        "the new process served nothing"
    );
    assert_eq!(keep.request("/").unwrap(), me);
    assert!(!old.is_finished());
    upgrade_for_good(&upgrade, addr, &mut keep);
    old.join().unwrap().unwrap();
}

#[cfg(feature = "rt-mio")]
#[test]
fn crash_during_probation_rolls_back_mio() {
    crash_rolls_back_on(Server::run_mio);
}

#[cfg(feature = "rt-tokio")]
#[test]
fn crash_during_probation_rolls_back_tokio() {
    crash_rolls_back_on(|s| {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(s.run_tokio())
    });
}

/// The health check (which reaches the new process through the shared
/// listener) fails during the probation: the new process is stopped and the
/// old one resumes.
#[test]
fn failing_health_check_rolls_back() {
    let upgrade = Upgrade::new();
    upgrade.set_probation(Duration::from_secs(10));
    upgrade.set_health_check_interval(Duration::from_millis(200));
    let (addr, old) = start_old(&upgrade);
    let me = format!("gen1:{}", std::process::id());
    let checks = Arc::new(AtomicUsize::new(0));
    upgrade.set_health_check({
        let checks = Arc::clone(&checks);
        move || {
            checks.fetch_add(1, Ordering::SeqCst);
            get(addr, "/health").map(|_| ())
        }
    });
    let mut keep = KeepAlive::connect(addr);
    assert_eq!(keep.request("/").unwrap(), me);

    let started = Instant::now();
    let mut pid = 0;
    let err = upgrade
        .spawn_with(|env| {
            let child = new_process("tcp", addr.port(), &[(SICK, "1".into())])
                .envs(env)
                .spawn()?;
            pid = child.id();
            Ok::<_, std::io::Error>(child)
        })
        .unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("health check failed"), "{msg}");
    assert!(msg.contains("503"), "{msg}");
    // Stopped with SIGTERM, well before the end of the probation.
    assert!(msg.contains("signal: 15"), "{msg}");
    assert!(started.elapsed() < Duration::from_secs(5));
    assert!(checks.load(Ordering::SeqCst) >= 1);
    assert!(!alive(pid), "the new process was not stopped");

    assert_eq!(get(addr, "/").unwrap(), me);
    assert_eq!(keep.request("/").unwrap(), me);
    assert!(!old.is_finished());

    upgrade.set_health_check(|| Ok::<_, String>(()));
    upgrade_for_good(&upgrade, addr, &mut keep);
    old.join().unwrap().unwrap();
}

/// A health check that hangs counts as failed after its timeout, and does
/// not keep a crash of the new process from being noticed meanwhile.
#[test]
fn hung_health_check_times_out_and_rolls_back() {
    let upgrade = Upgrade::new();
    upgrade.set_probation(Duration::from_secs(10));
    upgrade.set_health_check_interval(Duration::from_millis(100));
    upgrade.set_health_check_timeout(Duration::from_millis(500));
    let (addr, old) = start_old(&upgrade);
    let me = format!("gen1:{}", std::process::id());
    upgrade.set_health_check(|| {
        std::thread::sleep(Duration::from_secs(3600));
        Ok::<_, String>(())
    });
    let started = Instant::now();
    let mut pid = 0;
    let err = upgrade
        .spawn_with(|env| {
            let child = new_process("tcp", addr.port(), &[]).envs(env).spawn()?;
            pid = child.id();
            Ok::<_, std::io::Error>(child)
        })
        .unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("did not answer"), "{msg}");
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
    assert!(!alive(pid), "the new process was not stopped");
    assert_eq!(get(addr, "/").unwrap(), me);

    // A new process that crashes while a (hung) check runs is noticed at once.
    upgrade.set_health_check_timeout(Duration::from_secs(60));
    let started = Instant::now();
    let err = upgrade
        .spawn_with(|env| {
            new_process("tcp", addr.port(), &[(CRASH_MS, "300".into())])
                .envs(env)
                .spawn()
        })
        .unwrap_err();
    // Noticed as the exit or as the channel closing, whichever comes first.
    assert!(err.to_string().contains("exit"), "{err}");
    assert!(!err.to_string().contains("health check"), "{err}");
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(get(addr, "/").unwrap(), me);

    upgrade.set_health_check(|| Ok::<_, String>(()));
    let mut keep = KeepAlive::connect(addr);
    upgrade_for_good(&upgrade, addr, &mut keep);
    old.join().unwrap().unwrap();
}

/// The new process gives up by itself (`Upgrade::abort`): rolled back, with
/// its reason.
#[test]
fn new_process_abort_rolls_back() {
    let upgrade = Upgrade::new();
    upgrade.set_probation(Duration::from_secs(10));
    let (addr, old) = start_old(&upgrade);
    let me = format!("gen1:{}", std::process::id());
    let mut pid = 0;
    let err = upgrade
        .spawn_with(|env| {
            let child = new_process("tcp", addr.port(), &[(ABORT_MS, "300".into())])
                .envs(env)
                .spawn()?;
            pid = child.id();
            Ok::<_, std::io::Error>(child)
        })
        .unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("startup check failed"), "{msg}");
    assert!(!alive(pid), "the new process was not stopped");
    assert_eq!(get(addr, "/").unwrap(), me);
    assert!(!old.is_finished());
}

/// A healthy new process: during the probation, new connections go to it
/// while an idle keep-alive connection stays with the old process; after it
/// the connection moves and `spawn_with` returns `Ok`.
#[test]
fn healthy_new_process_takes_over_after_probation() {
    const PROBATION: Duration = Duration::from_millis(1500);
    let upgrade = Upgrade::new();
    upgrade.set_probation(PROBATION);
    upgrade.set_health_check_interval(Duration::from_millis(200));
    let (addr, old) = start_old(&upgrade);
    let me = format!("gen1:{}", std::process::id());
    let checks = Arc::new(AtomicUsize::new(0));
    upgrade.set_health_check({
        let checks = Arc::clone(&checks);
        move || {
            checks.fetch_add(1, Ordering::SeqCst);
            get(addr, "/health").map(|_| ())
        }
    });
    let mut keep = KeepAlive::connect(addr);
    assert_eq!(keep.request("/").unwrap(), me);

    let pid = Arc::new(Mutex::new(0));
    let started = Instant::now();
    let spawner = std::thread::spawn({
        let (upgrade, pid) = (upgrade.clone(), Arc::clone(&pid));
        move || {
            upgrade.spawn_with(|env| {
                let child = new_process("tcp", addr.port(), &[]).envs(env).spawn()?;
                *pid.lock().unwrap() = child.id();
                Ok::<_, std::io::Error>(child)
            })
        }
    });
    // Wait for the new process to take the new connections.
    let deadline = Instant::now() + Duration::from_secs(10);
    let new = loop {
        let body = get(addr, "/").unwrap();
        if body.starts_with("gen2:") {
            break body;
        }
        assert!(Instant::now() < deadline, "the new process never served");
        std::thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(new, format!("gen2:{}", *pid.lock().unwrap()));
    // On probation: the kept connection is still the old process's.
    assert!(!spawner.is_finished());
    assert_eq!(keep.request("/").unwrap(), me);

    spawner.join().unwrap().unwrap();
    assert!(
        started.elapsed() >= PROBATION,
        "returned before the probation ended"
    );
    assert!(checks.load(Ordering::SeqCst) >= 2);
    // Past it, the old server hands its connection over and stops.
    old.join().unwrap().unwrap();
    assert_eq!(keep.request("/").unwrap(), new);
    assert_eq!(get(addr, "/").unwrap(), new);
    let _ = get(addr, "/quit");
}

/// HTTP/3: the old process stops reading the shared UDP socket while the new
/// one is on probation (which forwards the old connections' datagrams to
/// it), and reads it again once the new process crashed: fresh connections
/// work again, and the open one was served by the old process throughout.
#[cfg(feature = "h3")]
#[test]
fn h3_crash_during_probation_rolls_back() {
    use h3::{H3Client, fetch};
    let upgrade = Upgrade::new();
    upgrade.set_probation(Duration::from_secs(10));
    let (addr, old) = h3::start_old(&upgrade);
    let me = format!("gen1:{}", std::process::id());

    let mut client = H3Client::connect(addr).unwrap();
    assert_eq!(client.body("/").unwrap(), me);
    client.settle(Duration::from_millis(100));

    let pid = Arc::new(Mutex::new(0));
    let spawner = std::thread::spawn({
        let (upgrade, pid) = (upgrade.clone(), Arc::clone(&pid));
        move || {
            upgrade.spawn_with(|env| {
                let child = new_process("h3", addr.port(), &[(CRASH_MS, "1500".into())])
                    .envs(env)
                    .spawn()?;
                *pid.lock().unwrap() = child.id();
                Ok::<_, std::io::Error>(child)
            })
        }
    });
    // A fresh connection reaches the new process...
    let deadline = Instant::now() + Duration::from_secs(10);
    let new = loop {
        client.settle(Duration::from_millis(20));
        if let Ok(body) = fetch(addr, "/")
            && body.starts_with("gen2:")
        {
            break body;
        }
        assert!(Instant::now() < deadline, "the new process never served");
    };
    assert!(!spawner.is_finished(), "the new process failed too early");
    assert_eq!(new, format!("gen2:{}", *pid.lock().unwrap()));
    // ... while the open one is still served here, through the forwarding.
    assert_eq!(client.body("/").unwrap(), me);

    while !spawner.is_finished() {
        client.settle(Duration::from_millis(20));
    }
    let err = spawner.join().unwrap().unwrap_err().to_string();
    assert!(err.contains("probation"), "{err}");
    // Reading the socket again: fresh connections are answered here, soon.
    let resumed = Instant::now();
    loop {
        if let Ok(body) = fetch(addr, "/") {
            assert_eq!(body, me);
            break;
        }
        assert!(
            resumed.elapsed() < Duration::from_secs(1),
            "HTTP/3 never resumed"
        );
    }
    assert_eq!(client.body("/").unwrap(), me);
    assert!(!old.is_finished());
}

/// The HTTP/3 server and a minimal client (from `tests/upgrade_h3.rs`).
#[cfg(feature = "h3")]
mod h3 {
    use std::net::{SocketAddr, UdpSocket};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use compcol::hpack::HeaderField;
    use compcol::qpack::{QpackDecoder, QpackEncoder};
    use purecrypto::quic::{QuicConfig, QuicConnection, StreamId};

    use httpsd::upgrade::Upgrade;
    use httpsd::{Request, Response, Server};

    /// An HTTP/3 server answering `<generation>:<pid>`; `/quit` exits.
    pub(crate) fn serve_h3(
        generation: &'static str,
        port: u16,
        upgrade: Upgrade,
    ) -> httpsd::Result<()> {
        Server::bind(("127.0.0.1", port))?
            .tls(httpsd::tls::TlsAcceptor::self_signed(&["localhost"])?)
            .handler(move |req: &Request| match req.path() {
                "/quit" => {
                    std::thread::spawn(|| {
                        std::thread::sleep(Duration::from_millis(100));
                        std::process::exit(0);
                    });
                    Response::text("bye")
                }
                _ => Response::text(format!("{generation}:{}", std::process::id())),
            })
            .upgrade(upgrade)
            .run_h3()
    }

    /// Start the old HTTP/3 server in this process on a free port.
    pub(crate) fn start_old(
        upgrade: &Upgrade,
    ) -> (SocketAddr, std::thread::JoinHandle<httpsd::Result<()>>) {
        loop {
            let port = UdpSocket::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port();
            let u = upgrade.clone();
            let handle = std::thread::spawn(move || serve_h3("gen1", port, u));
            let addr = SocketAddr::from(([127, 0, 0, 1], port));
            let deadline = Instant::now() + Duration::from_secs(20);
            loop {
                if fetch(addr, "/").is_ok() {
                    return (addr, handle);
                }
                if handle.is_finished() {
                    break;
                }
                assert!(Instant::now() < deadline, "server never came up");
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }

    /// A purecrypto QUIC client config that trusts any certificate.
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
    pub(crate) struct H3Client {
        sock: UdpSocket,
        server: SocketAddr,
        quic: QuicConnection,
        created: Instant,
    }

    impl H3Client {
        pub(crate) fn connect(server: SocketAddr) -> Result<H3Client, String> {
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
        pub(crate) fn settle(&mut self, dur: Duration) {
            let until = Instant::now() + dur;
            let _ = self.pump_until(
                dur + Duration::from_secs(1),
                |_| Ok(Instant::now() >= until),
            );
        }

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

        /// A request answered `200`: its body.
        pub(crate) fn body(&mut self, path: &str) -> Result<String, String> {
            let id = self.start(path)?;
            let mut raw = Vec::new();
            self.pump_until(Duration::from_secs(5), |c| {
                let mut buf = [0u8; 4096];
                loop {
                    match c.quic.read(id, &mut buf) {
                        Ok((0, fin)) => return Ok(fin),
                        Ok((n, fin)) => {
                            raw.extend_from_slice(&buf[..n]);
                            if fin {
                                return Ok(true);
                            }
                        }
                        Err(e) => return Err(format!("stream failed: {e:?}")),
                    }
                }
            })?;
            match parse_response(&raw)? {
                (200, body) => Ok(body),
                (status, body) => Err(format!("status {status}: {body}")),
            }
        }
    }

    /// One request on a fresh connection (left cleanly acknowledged).
    pub(crate) fn fetch(addr: SocketAddr, path: &str) -> Result<String, String> {
        let mut c = H3Client::connect(addr)?;
        let body = c.body(path)?;
        c.settle(Duration::from_millis(50));
        Ok(body)
    }
}
