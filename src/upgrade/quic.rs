//! HTTP/3 (QUIC) connections across a handover.
//!
//! Both processes share the UDP socket, and every connection ID httpsd
//! issues starts with its process's *generation* (see `rt::quic`), so a
//! datagram tells which process owns its connection. The old process sends
//! its generation to the new one (`QUIC_GENERATION`), which picks another.
//!
//! * **Spawn mode.** Once the new process is ready, the old one's loops stop
//!   reading the shared socket; the new process reads everything and sends
//!   the datagrams of the old process's connections back to it over the
//!   channel (`QUIC_DGRAM`), where they are injected into the right loop. The
//!   old loops keep serving their connections that way (responses leave the
//!   shared socket directly) and export each one as soon as it is quiescent
//!   (`QUIC_CONN`); the new process imports it and carries on. An old loop
//!   stops once it holds no connection. A connection still busy at the
//!   migration deadline (a long download, a long poll, requests back to
//!   back) is not cut: like a busy TCP connection it is finished by the old
//!   process, which keeps serving it — and still moves it should it become
//!   quiescent — until it closes or times out, up to the drain timeout
//!   (`Upgrade::set_h3_drain_timeout`). There the loop closes those left
//!   (`CONNECTION_CLOSE`, so their clients reconnect at once, to the new
//!   process) and stops. `DONE` follows only after every old loop stopped,
//!   so forwarding never ends while the old process still owns a connection
//!   (the new process has no timer of its own on it).
//! * **Exec mode.** The loops keep reading, refuse new requests (clients
//!   retry them), export their connections as they quiesce, and stop once
//!   empty or at the deadline, closing those left; the exported connections
//!   go into the state file and the new image imports them.
//!
//! Spawn mode does not refuse new requests, not even past the deadline.
//! Refusing (`H3_REQUEST_REJECTED`) does not make a connection quiescent
//! when its client keeps it busy: the client retries on the same connection
//! as soon as it reads the rejection, its retry rides along with the ACK
//! that would have let the connection go idle, gets rejected in turn, and
//! so on — every request would bounce until the drain timeout instead of
//! being served. A client that pauses between requests lets the connection
//! move without being nudged. (Exec mode refuses because it cannot serve
//! anything past its deadline: a rejected request is at least retried
//! against the new image.)
//!
//! A connection from a build that issued no generation-tagged connection IDs
//! (httpsd ≤ 0.2.1) cannot be told apart and is not moved.

use super::*;

#[cfg(feature = "h3")]
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender};

#[cfg(feature = "h3")]
use crate::rt::quic::{ConnBlob, Forwarded, Forwarder, Generation, LoopHandle};

/// Spawn mode, new process: datagrams queued for the old process at most;
/// past it they are dropped (QUIC recovers from loss).
#[cfg(feature = "h3")]
const FORWARD_QUEUE: usize = 4096;
/// Old process: how often a handover watcher checks whether its loop is
/// empty.
#[cfg(feature = "h3")]
const WATCH_POLL: Duration = Duration::from_millis(20);
/// Old process: how long a loop giving up on its connections may take to
/// send their `CONNECTION_CLOSE`.
#[cfg(feature = "h3")]
const CLOSE_GRACE: Duration = Duration::from_millis(500);
/// Old process: how long a stopping loop may take to hand back what it
/// exported last.
#[cfg(feature = "h3")]
const DRAIN_GRACE: Duration = Duration::from_secs(2);

/// The HTTP/3 side of [`State`].
#[derive(Default)]
pub(super) struct QuicState {
    /// New process: the generation of the process we replace.
    pub(super) prev_generation: Option<u16>,
    /// New process: connections received before the loop of their socket
    /// registered.
    pub(super) pending: Vec<Blob>,
    /// Old process: handover watchers still running.
    pub(super) busy: usize,
    /// Old process, exec mode: connections exported for the new image.
    pub(super) exec_blobs: Vec<Blob>,
    /// Running loops.
    #[cfg(feature = "h3")]
    loops: Vec<QuicLoop>,
    /// New process, spawn mode: frames for the old process, until `DONE`.
    #[cfg(feature = "h3")]
    forward: Option<SyncSender<Vec<u8>>>,
    /// ... and their receiving end, until READY starts the sender thread.
    #[cfg(feature = "h3")]
    forward_rx: Option<Receiver<Vec<u8>>>,
    /// Old process, spawn mode: the channel end the forwarded datagrams are
    /// read from, shut down after `DONE` to end the reader.
    #[cfg(feature = "h3")]
    reader: Option<UnixStream>,
}

/// An exported connection in transit: the address of the UDP socket it
/// belongs to and its state (traffic secrets: wiped on drop).
pub(super) struct Blob {
    pub(super) addr: SocketAddr,
    pub(super) state: SecretBuf,
}

/// A running HTTP/3 loop registered with the handle.
#[cfg(feature = "h3")]
#[derive(Clone)]
struct QuicLoop {
    run: u64,
    addr: SocketAddr,
    handle: LoopHandle,
    /// Stops the loop (its run's shutdown handle).
    stop: Shutdown,
}

/// The generation this process's loops tag their connection IDs with, to
/// pass to the process we hand over to.
pub(super) fn own_generation(st: &State) -> Option<u16> {
    #[cfg(feature = "h3")]
    return st.quic.loops.first().map(|l| l.handle.generation());
    #[cfg(not(feature = "h3"))]
    {
        let _ = st;
        None
    }
}

/// Whether `run` is an HTTP/3 loop whose handover this module manages
/// (rather than stopping it outright).
pub(super) fn is_quic_run(st: &State, run: u64) -> bool {
    #[cfg(feature = "h3")]
    return st.quic.loops.iter().any(|l| l.run == run);
    #[cfg(not(feature = "h3"))]
    {
        let _ = (st, run);
        false
    }
}

/// A run ended: forget its loops.
pub(super) fn end_run(st: &mut State, run: u64) {
    #[cfg(feature = "h3")]
    st.quic.loops.retain(|l| l.run != run);
    #[cfg(not(feature = "h3"))]
    let _ = (st, run);
}

/// Whether a loop serves (or will serve) the UDP socket at `addr`: one is
/// registered, its server claimed the socket and is about to start it, or
/// the socket is inherited and not claimed yet.
fn has_taker(st: &State, addr: SocketAddr) -> bool {
    st.inherited
        .iter()
        .chain(st.listeners.iter().map(|(_, l)| l))
        .any(|l| l.role == Role::Quic && l.addr == addr)
}

/// Drop received connections no loop will take.
pub(super) fn prune(st: &mut State) {
    let pending = std::mem::take(&mut st.quic.pending);
    st.quic.pending = pending
        .into_iter()
        .filter(|b| has_taker(st, b.addr))
        .collect();
}

/// New process: the old one sent its generation. In spawn mode (`spawn`),
/// prepare the queue its datagrams are forwarded through.
pub(super) fn set_prev_generation(st: &mut State, generation: u16, spawn: bool) {
    st.quic.prev_generation = Some(generation);
    #[cfg(feature = "h3")]
    if spawn {
        let (tx, rx) = mpsc::sync_channel(FORWARD_QUEUE);
        st.quic.forward = Some(tx);
        st.quic.forward_rx = Some(rx);
    }
    #[cfg(not(feature = "h3"))]
    let _ = spawn;
}

/// Spawn mode, new process, right after READY: start sending the queued
/// datagrams to the old process over `sock`.
pub(super) fn start_forwarding(st: &mut State, sock: &UnixStream) {
    #[cfg(feature = "h3")]
    if let Some(rx) = st.quic.forward_rx.take() {
        let sock = match sock.try_clone() {
            Ok(s) => s,
            Err(e) => {
                eprintln!("httpsd: upgrade: cannot forward HTTP/3 datagrams: {e}");
                return;
            }
        };
        let spawned = std::thread::Builder::new()
            .name("httpsd-upgrade-fwd".into())
            .spawn(move || {
                // Ends once every hook and the state's sender are gone (DONE),
                // or the old process went away.
                for frame in rx {
                    if sys::send_with_fds(&sock, &frame, &[]).is_err() {
                        return;
                    }
                }
            });
        if let Err(e) = spawned {
            eprintln!("httpsd: upgrade: cannot forward HTTP/3 datagrams: {e}");
        }
    }
    #[cfg(not(feature = "h3"))]
    let _ = (st, sock);
}

/// New process: a connection the old process exported for the loop on
/// `addr` (state file or `QUIC_CONN`). Import it, keep it until that loop
/// starts, or drop it if none will.
pub(super) fn route(upgrade: &Upgrade, addr: SocketAddr, state: &[u8]) {
    let mut st = upgrade.lock();
    #[cfg(feature = "h3")]
    if let Some(l) = st.quic.loops.iter().find(|l| l.addr == addr) {
        let handle = l.handle.clone();
        drop(st);
        import(&handle, state);
        return;
    }
    if has_taker(&st, addr) {
        let mut copy = SecretBuf::with_capacity(state.len());
        copy.extend_from_slice(state);
        st.quic.pending.push(Blob { addr, state: copy });
    }
}

#[cfg(feature = "h3")]
fn import(handle: &LoopHandle, state: &[u8]) {
    // The loop reports a failed import itself.
    let _ = handle.import(ConnBlob::from_vec(state.to_vec()));
}

/// Spawn mode, new process: the old process is done (`DONE`, or the channel
/// closed): nothing more is forwarded to it.
pub(super) fn prev_done(upgrade: &Upgrade) {
    #[cfg(feature = "h3")]
    {
        let mut st = upgrade.lock();
        st.quic.forward = None;
        st.quic.forward_rx = None;
        let loops = st.quic.loops.clone();
        drop(st);
        for l in loops {
            let _ = l.handle.set_forwarder(None);
        }
    }
    #[cfg(not(feature = "h3"))]
    let _ = upgrade;
}

#[cfg(feature = "h3")]
impl RunGuard {
    /// The generation for a new HTTP/3 loop: this process's, chosen to
    /// differ from the process we replace.
    pub(crate) fn quic_generation(&self) -> Generation {
        match self.upgrade.lock().quic.prev_generation {
            Some(prev) => crate::rt::quic::avoid_generation(prev),
            None => crate::rt::quic::process_generation(),
        }
    }

    /// Register the HTTP/3 loop serving the UDP socket bound at `addr`
    /// (before it starts): it receives the connections handed over for that
    /// socket, forwards the previous process's datagrams to it (spawn mode),
    /// and moves its own connections when this process is handed over.
    /// `stop` stops the loop; the handover triggers it once done.
    pub(crate) fn quic_loop(&self, addr: SocketAddr, handle: LoopHandle, stop: Shutdown) {
        let mut st = self.upgrade.lock();
        st.quic.loops.push(QuicLoop {
            run: self.id,
            addr,
            handle: handle.clone(),
            stop,
        });
        if let (Some(generation), Some(tx)) = (st.quic.prev_generation, st.quic.forward.clone()) {
            let _ = handle.set_forwarder(Some(Forwarder {
                generations: vec![generation],
                hook: Arc::new(move |f: Forwarded| {
                    // Never block the loop: drop when the queue is full.
                    let _ = tx.try_send(wire::quic_dgram(addr, f.peer, &f.datagram));
                }),
            }));
        }
        let pending = std::mem::take(&mut st.quic.pending);
        let (mine, rest): (Vec<Blob>, Vec<Blob>) =
            pending.into_iter().partition(|b| b.addr == addr);
        st.quic.pending = rest;
        drop(st);
        for blob in mine {
            import(&handle, &blob.state);
        }
    }
}

/// Where a handover watcher delivers the connections its loop exports.
#[derive(Clone)]
pub(super) enum Out {
    /// Spawn mode: `QUIC_CONN` frames on the channel to the new process.
    Spawn(#[cfg_attr(not(feature = "h3"), allow(dead_code))] Arc<Mutex<Option<UnixStream>>>),
    /// Exec mode: `QuicState::exec_blobs`, for the state file.
    Exec,
}

/// The old process hands over: every HTTP/3 loop starts moving its
/// connections to `out` until it is empty or `until`, then closes those left
/// and stops. `deadline` is the migration deadline (`until` in exec mode;
/// in spawn mode busy connections are served past it, up to `until`). In
/// spawn mode (`reader` set: the channel end the new process forwards
/// datagrams on, with what was read past READY) the loops stop reading the
/// shared socket first. Counts the watchers in `QuicState::busy`.
pub(super) fn start_handover(
    upgrade: &Upgrade,
    st: &mut State,
    out: Out,
    deadline: Instant,
    until: Instant,
    reader: Option<(UnixStream, FrameReader)>,
) {
    #[cfg(feature = "h3")]
    {
        let loops = st.quic.loops.clone();
        if loops.is_empty() {
            return;
        }
        if let Some((sock, rest)) = reader {
            if let Ok(ctl) = sock.try_clone() {
                st.quic.reader = Some(ctl);
            }
            let targets: Vec<(SocketAddr, LoopHandle)> =
                loops.iter().map(|l| (l.addr, l.handle.clone())).collect();
            let spawned = std::thread::Builder::new()
                .name("httpsd-upgrade-inject".into())
                .spawn(move || read_forwarded(sock, rest, targets));
            if let Err(e) = spawned {
                eprintln!("httpsd: upgrade: cannot receive forwarded datagrams: {e}");
            }
            for l in &loops {
                let _ = l.handle.stop_reading();
            }
        } else {
            // Exec: no new requests, so busy connections quiesce.
            for l in &loops {
                let _ = l.handle.refuse_new_requests();
            }
        }
        for l in loops {
            st.quic.busy += 1;
            let (upgrade, out) = (upgrade.clone(), out.clone());
            let spawned = std::thread::Builder::new()
                .name("httpsd-upgrade-quic".into())
                .spawn({
                    let l = l.clone();
                    move || watch(&upgrade, &l, &out, deadline, until)
                });
            if spawned.is_err() {
                // Nobody moves its connections: just stop it.
                st.quic.busy -= 1;
                l.stop.trigger();
            }
        }
    }
    #[cfg(not(feature = "h3"))]
    let _ = (upgrade, st, out, deadline, until, reader);
}

/// Spawn mode, old process, after `DONE`: stop reading forwarded datagrams.
pub(super) fn end_spawn(st: &mut State) {
    #[cfg(feature = "h3")]
    if let Some(sock) = st.quic.reader.take() {
        let _ = sock.shutdown(std::net::Shutdown::Both);
    }
    #[cfg(not(feature = "h3"))]
    let _ = st;
}

/// Move one loop's connections to `out` as they quiesce, until it holds
/// none or `until` (past the migration `deadline` it keeps serving those
/// still busy); then close those left and stop it.
#[cfg(feature = "h3")]
fn watch(upgrade: &Upgrade, l: &QuicLoop, out: &Out, deadline: Instant, until: Instant) {
    let (tx, rx) = mpsc::channel();
    let mut warned = false;
    if l.handle.export_quiescent(tx).is_ok() {
        loop {
            match rx.recv_timeout(WATCH_POLL) {
                Ok(blob) => deliver(upgrade, l.addr, out, &blob),
                Err(RecvTimeoutError::Timeout) => {
                    let (left, now) = (l.handle.connection_count(), Instant::now());
                    if left == 0 || now >= until || l.stop.is_triggered() {
                        break;
                    }
                    if now >= deadline && !warned {
                        warned = true;
                        eprintln!(
                            "httpsd: upgrade: {left} HTTP/3 connection(s) on {} still busy \
                             at the migration timeout; serving them here until they finish",
                            l.addr
                        );
                    }
                }
                Err(RecvTimeoutError::Disconnected) => break,
            }
        }
    }
    let left = l.handle.connection_count();
    if left > 0 && !l.stop.is_triggered() {
        // Given up on: tell their clients, which then reconnect (to the new
        // process) at once rather than at their idle timeout.
        eprintln!(
            "httpsd: upgrade: closing {left} HTTP/3 connection(s) on {} not moved",
            l.addr
        );
        if let Ok(sent) = l.handle.close_all() {
            let _ = sent.recv_timeout(CLOSE_GRACE);
        }
    }
    l.stop.trigger();
    // The loop drops its sink on exit; deliver what it exported meanwhile.
    let until = Instant::now() + DRAIN_GRACE;
    while let Some(left) = until.checked_duration_since(Instant::now()) {
        match rx.recv_timeout(left) {
            Ok(blob) => deliver(upgrade, l.addr, out, &blob),
            Err(_) => break,
        }
    }
    let mut st = upgrade.lock();
    st.quic.busy -= 1;
    upgrade.inner.cond.notify_all();
}

#[cfg(feature = "h3")]
fn deliver(upgrade: &Upgrade, addr: SocketAddr, out: &Out, blob: &ConnBlob) {
    match out {
        Out::Spawn(channel) => {
            let mut channel = lock_ignoring_poison(channel);
            let Some(sock) = channel.as_ref() else {
                return; // the handover of connections was abandoned
            };
            let frame = wire::encode_quic_conn_frame(addr, blob.as_bytes());
            if let Err(e) = sys::send_with_fds(sock, &frame, &[]) {
                // The stream may now hold a partial frame: send nothing more.
                eprintln!("httpsd: upgrade: handing an HTTP/3 connection over failed: {e}");
                channel.take();
            }
        }
        Out::Exec => {
            let mut state = SecretBuf::with_capacity(blob.as_bytes().len());
            state.extend_from_slice(blob.as_bytes());
            upgrade.lock().quic.exec_blobs.push(Blob { addr, state });
        }
    }
}

/// Spawn mode, old process: inject the datagrams the new process forwards
/// into the loop of their socket, until the channel closes.
#[cfg(feature = "h3")]
fn read_forwarded(sock: UnixStream, mut reader: FrameReader, loops: Vec<(SocketAddr, LoopHandle)>) {
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        loop {
            let frame = match reader.next_frame() {
                Ok(Some(f)) => f,
                Ok(None) => break,
                Err(e) => {
                    eprintln!("httpsd: upgrade: forwarded datagrams: {e}");
                    return;
                }
            };
            if frame.kind != kind::QUIC_DGRAM {
                continue;
            }
            let Ok((addr, peer, datagram)) = wire::parse_quic_dgram(&frame.payload) else {
                continue;
            };
            if let Some((_, handle)) = loops.iter().find(|(a, _)| *a == addr) {
                let _ = handle.inject(Forwarded {
                    datagram: datagram.to_vec(),
                    peer,
                    local: Some(addr),
                    generation: handle.generation(),
                });
            }
        }
        let mut fds = Vec::new();
        match sys::recv_with_fds(&sock, &mut buf, &mut fds) {
            Ok(0) | Err(_) => return,
            Ok(n) => reader.feed(&buf[..n]),
        }
    }
}
