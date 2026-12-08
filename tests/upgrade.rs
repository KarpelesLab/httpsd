//! End-to-end seamless-upgrade tests: real processes handing a listening
//! socket over while a client keeps connecting.
//!
//! The test binary doubles as the server processes: when `HTTPSD_TEST_ROLE` is
//! set, the `role_entry` test turns into the requested server role instead of
//! being a no-op. The parent test drives it as a client.
#![cfg(all(unix, feature = "upgrade", feature = "rt-threadpool"))]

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

/// Wait until the server answers (initial startup only). `alive` reports
/// whether the server is still starting; `false` (e.g. its bind failed) makes
/// this return `false` at once.
fn wait_up_or_dead(addr: SocketAddr, mut alive: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + Duration::from_secs(20);
    while get(addr, "/").is_err() {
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

/// A server answering `<generation>:<pid>`, `/quit` exits the process,
/// `/exec` (old exec-mode role) triggers an in-place handover.
fn serve(generation: &'static str, port: u16, upgrade: Upgrade) -> httpsd::Result<()> {
    let u = upgrade.clone();
    Server::bind(("127.0.0.1", port))?
        .workers(4)
        .handler(move |req: &Request| match req.path() {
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

/// Hammer `addr` with fresh connections until `stop`; record every outcome.
fn client_loop(
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
) -> std::thread::JoinHandle<(Vec<String>, Vec<String>)> {
    std::thread::spawn(move || {
        let mut ok = Vec::new();
        let mut errors = Vec::new();
        while !stop.load(Ordering::SeqCst) {
            match get(addr, "/") {
                Ok(body) => ok.push(body),
                Err(e) => errors.push(e.to_string()),
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        (ok, errors)
    })
}

fn wait_for_generation(addr: SocketAddr, generation: &str) {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if let Ok(body) = get(addr, "/")
            && body.starts_with(generation)
        {
            return;
        }
        assert!(Instant::now() < deadline, "{generation} never took over");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn spawn_handover_refuses_no_connection() {
    let upgrade = Upgrade::new();
    let (port, old) = start_local(|port| {
        let upgrade = upgrade.clone();
        std::thread::spawn(move || serve("gen1", port, upgrade))
    });
    let addr: SocketAddr = ([127, 0, 0, 1], port).into();

    let stop = Arc::new(AtomicBool::new(false));
    let client = client_loop(addr, Arc::clone(&stop));
    std::thread::sleep(Duration::from_millis(150));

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

    // The old server stops accepting and its run() returns.
    old.join().unwrap().unwrap();
    wait_for_generation(addr, "gen2");
    std::thread::sleep(Duration::from_millis(150));
    stop.store(true, Ordering::SeqCst);
    let (ok, errors) = client.join().unwrap();
    let _ = get(addr, "/quit");

    assert!(
        errors.is_empty(),
        "connections failed during handover: {errors:?}"
    );
    let me = std::process::id();
    let new = *child_pid.lock().unwrap();
    assert!(ok.iter().any(|b| *b == format!("gen1:{me}")));
    assert!(ok.iter().any(|b| *b == format!("gen2:{new}")));
    // Once the new process answered, the old one never did again.
    let first_new = ok.iter().position(|b| b.starts_with("gen2")).unwrap();
    assert!(ok[first_new..].iter().all(|b| b.starts_with("gen2")));
}

#[test]
fn failed_spawn_keeps_the_old_server_serving() {
    let upgrade = Upgrade::new();
    upgrade.set_ready_timeout(Duration::from_secs(5));
    let (port, _old) = start_local(|port| {
        let upgrade = upgrade.clone();
        std::thread::spawn(move || serve("gen1", port, upgrade))
    });
    let addr: SocketAddr = ([127, 0, 0, 1], port).into();

    // A "new binary" that exits at once without taking over.
    let err = upgrade
        .spawn_with(|env| {
            Command::new("/bin/sh")
                .args(["-c", "exit 7"])
                .envs(env)
                .spawn()
        })
        .unwrap_err();
    assert!(err.to_string().contains("exited"), "{err}");
    // A launcher that fails to start anything.
    assert!(
        upgrade
            .spawn_with(|_| Command::new("/nonexistent/binary").spawn())
            .is_err()
    );

    assert!(get(addr, "/").unwrap().starts_with("gen1"));
    // And a later, good upgrade still works.
    upgrade
        .spawn_with(|env| {
            Command::new(std::env::current_exe().unwrap())
                .args(role_args())
                .env(ROLE, "spawn-new")
                .env(PORT, port.to_string())
                .envs(env)
                .stdout(Stdio::null())
                .spawn()
        })
        .unwrap();
    wait_for_generation(addr, "gen2");
    let _ = get(addr, "/quit");
}

#[test]
fn exec_handover_keeps_pid_and_refuses_no_connection() {
    let (port, mut old) = loop {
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
            break (port, child);
        }
    };
    let addr: SocketAddr = ([127, 0, 0, 1], port).into();
    let pid = old.id();
    assert_eq!(get(addr, "/").unwrap(), format!("gen1:{pid}"));

    let stop = Arc::new(AtomicBool::new(false));
    let client = client_loop(addr, Arc::clone(&stop));
    std::thread::sleep(Duration::from_millis(150));
    assert_eq!(get(addr, "/exec").unwrap(), "execing");
    wait_for_generation(addr, "gen2");
    std::thread::sleep(Duration::from_millis(150));
    stop.store(true, Ordering::SeqCst);
    let (ok, errors) = client.join().unwrap();

    // Same process, new image.
    assert_eq!(get(addr, "/").unwrap(), format!("gen2:{pid}"));
    let _ = get(addr, "/quit");
    let status = old.wait().unwrap();
    assert!(status.success(), "{status}");

    assert!(
        errors.is_empty(),
        "connections failed during handover: {errors:?}"
    );
    assert!(ok.iter().any(|b| b.starts_with("gen1")));
    assert!(ok.iter().any(|b| b.starts_with("gen2")));
}

/// Spawn-hand over from a server on another runtime (`run_old` runs it) to a
/// thread-pool server in a new process.
#[cfg(any(feature = "rt-mio", feature = "rt-tokio"))]
fn spawn_handover_from(run_old: fn(Server) -> httpsd::Result<()>) {
    let upgrade = Upgrade::new();
    let (port, old) = start_local(|port| {
        let server = Server::bind(("127.0.0.1", port))
            .unwrap()
            .handler(|_: &Request| Response::text(format!("gen1:{}", std::process::id())))
            .upgrade(upgrade.clone());
        std::thread::spawn(move || run_old(server))
    });
    let addr: SocketAddr = ([127, 0, 0, 1], port).into();
    let stop = Arc::new(AtomicBool::new(false));
    let client = client_loop(addr, Arc::clone(&stop));
    std::thread::sleep(Duration::from_millis(100));
    upgrade
        .spawn_with(|env| {
            Command::new(std::env::current_exe().unwrap())
                .args(role_args())
                .env(ROLE, "spawn-new")
                .env(PORT, port.to_string())
                .envs(env)
                .stdout(Stdio::null())
                .spawn()
        })
        .unwrap();
    old.join().unwrap().unwrap();
    wait_for_generation(addr, "gen2");
    stop.store(true, Ordering::SeqCst);
    let (ok, errors) = client.join().unwrap();
    let _ = get(addr, "/quit");
    assert!(
        errors.is_empty(),
        "connections failed during handover: {errors:?}"
    );
    assert!(ok.iter().any(|b| b.starts_with("gen1")));
}

#[cfg(feature = "rt-mio")]
#[test]
fn spawn_handover_from_mio_runtime() {
    spawn_handover_from(|s| s.run_mio());
}

#[cfg(feature = "rt-tokio")]
#[test]
fn spawn_handover_from_tokio_current_thread_runtime() {
    spawn_handover_from(|s| {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(s.run_tokio())
    });
}
