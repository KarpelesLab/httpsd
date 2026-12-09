//! The QUIC/UDP server runtime that carries HTTP/3.
//!
//! A single UDP socket is multiplexed across clients. Each datagram is routed
//! to its connection by the Destination Connection ID it carries (see
//! [Connection IDs](#connection-ids) below), fed to that connection's
//! [`QuicConnection`](purecrypto::quic::QuicConnection), the per-connection
//! [`H3Conn`] then services any complete requests, and the connection's
//! outbound datagrams are written back. Loss-recovery timers are driven from
//! the socket read timeout.
//!
//! # Connection IDs
//!
//! Every connection ID this server issues is [`CID_LEN`] bytes long and starts
//! with the [`Generation`] of the process that issued it (QUIC-LB style), so
//! during a seamless binary upgrade — two processes sharing one UDP socket —
//! whichever process reads a datagram can tell which one owns it, even after
//! the client changed address. Datagrams for a connection of another
//! generation are handed to a forwarding hook ([`Forwarder`]); the owner gets
//! them back through [`LoopHandle::inject`].
//!
//! # Handover
//!
//! The event loop can be steered through a [`LoopHandle`] (see [`control`] and
//! [`run_with`]): inject forwarded datagrams, stop (and resume) reading the
//! shared socket, export every quiescent connection ([`export_conn`]) to a sink, import a
//! connection exported by another process ([`import_conn`]), refuse new
//! requests so busy connections quiesce, and close every connection it gives
//! up on (so its client reconnects at once). Without a handle the loop behaves
//! exactly as a plain HTTP/3 server.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use purecrypto::quic::{ConnectionIdGenerator, QuicConfig, QuicConnection};
use purecrypto::rng::{OsRng, RngCore};
use purecrypto::zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::h3::H3Conn;
use crate::proto::ConnInfo;
use crate::rt::shutdown::Shutdown;
use crate::session::SessionConfig;
use crate::tls::{ReloadableAcceptor, TlsAcceptor};

#[cfg(feature = "acme")]
use crate::acme::{AcmeManager, CertChoice};

/// Where the QUIC listener gets a certificate for each new connection.
pub(crate) enum CertSource {
    /// One static certificate for every connection (reloadable on SIGHUP).
    Static(ReloadableAcceptor),
    /// Per-SNI certificates from ACME, selected by peeking the QUIC Initial.
    #[cfg(feature = "acme")]
    Acme(AcmeManager),
}

/// What [`CertSource::acceptor_for`] decided for a new connection.
#[cfg_attr(not(feature = "acme"), allow(dead_code))]
enum Choice {
    /// Serve with this acceptor; the SNI, if the peek recovered it.
    Ready(Arc<TlsAcceptor>, Option<String>),
    /// The ClientHello isn't complete in the datagrams so far: keep them and
    /// retry when the client's next datagram arrives.
    NeedMore,
    /// Drop the datagrams (not a readable Initial, host not served, or no cert
    /// issued yet — the client retries or falls back to TCP).
    Drop,
}

impl CertSource {
    /// Choose the acceptor for a new connection from the client's first
    /// datagram(s), in arrival order. A ClientHello carrying a post-quantum
    /// key share (curl, current browsers) spans two datagrams, so the caller
    /// keeps them on [`Choice::NeedMore`] and calls again with the next one.
    ///
    /// The acceptor is an `Arc<TlsAcceptor>` so both arms unify: the static
    /// source hands out the reloadable cell's current acceptor by shared
    /// reference, while ACME yields a freshly owned one wrapped in an `Arc`.
    #[cfg_attr(not(feature = "acme"), allow(unused_variables))]
    fn acceptor_for(&self, peer: SocketAddr, datagrams: &[&[u8]]) -> Choice {
        // The QUIC ClientHello rides in the encrypted Initial; peek its SNI
        // without committing to a connection.
        let peek = purecrypto::quic::peek_initial_sni_datagrams(datagrams);
        match self {
            // One certificate for everyone: the SNI is only informational.
            CertSource::Static(reloadable) => Choice::Ready(
                reloadable.current(),
                peek.ok().flatten().and_then(|info| info.server_name),
            ),
            #[cfg(feature = "acme")]
            CertSource::Acme(mgr) => {
                let info = match peek {
                    Ok(Some(info)) => info,
                    Ok(None) => return Choice::NeedMore,
                    Err(_) => return Choice::Drop,
                };
                match mgr.choose_cached(info.server_name.as_deref(), peer.ip().is_loopback()) {
                    CertChoice::Serve(acceptor) => {
                        Choice::Ready(Arc::new(acceptor), info.server_name)
                    }
                    CertChoice::Reject => Choice::Drop,
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Generation-tagged connection IDs
// ---------------------------------------------------------------------------

/// Length of every connection ID httpsd issues, in bytes.
///
/// **Protocol constant — never change it.** Short-header packets do not carry
/// their Destination Connection ID length (RFC 9000 §17.3): every process that
/// reads a shared socket during a binary upgrade parses the DCID at this fixed
/// length, and an exported connection can only be imported by a process
/// minting CIDs of the same length. Changing it breaks upgrades between the
/// versions on either side of the change.
pub(crate) const CID_LEN: usize = 16;

/// Bytes at the start of each connection ID holding the issuing process's
/// [`Generation`], big-endian. The remaining `CID_LEN - CID_GENERATION_LEN`
/// bytes are random. **Protocol constant**, like [`CID_LEN`].
pub(crate) const CID_GENERATION_LEN: usize = 2;

// RFC 9000 caps QUIC v1 CIDs at 20 bytes; QUIC-LB recommends at least 8 bytes
// of entropy beside the routing information.
const _: () = assert!(CID_LEN <= 20 && CID_LEN - CID_GENERATION_LEN >= 8);

/// Identifies the process that issued a connection ID: the routing prefix of
/// every CID this server mints. Chosen at random per process; the upgrade
/// layer makes sure an old and a new process differ ([`avoid_generation`]).
pub(crate) type Generation = u16;

/// [`PROCESS_GENERATION`] before anything picked one.
const GENERATION_UNSET: u32 = u32::MAX;
/// The generation event loops of this process tag their CIDs with.
static PROCESS_GENERATION: AtomicU32 = AtomicU32::new(GENERATION_UNSET);

fn random_generation() -> Generation {
    let mut b = [0u8; CID_GENERATION_LEN];
    OsRng.fill_bytes(&mut b);
    Generation::from_be_bytes(b)
}

/// This process's generation, picked at random on first use. An event loop
/// reads it once, when it starts (unless its [`LoopControl`] names another).
pub(crate) fn process_generation() -> Generation {
    let cur = PROCESS_GENERATION.load(Ordering::Acquire);
    if cur != GENERATION_UNSET {
        return cur as Generation;
    }
    let fresh = random_generation();
    match PROCESS_GENERATION.compare_exchange(
        GENERATION_UNSET,
        u32::from(fresh),
        Ordering::AcqRel,
        Ordering::Acquire,
    ) {
        Ok(_) => fresh,
        Err(now) => now as Generation,
    }
}

/// Make sure this process's generation differs from `taken` (the generation
/// of the process handing over to us), re-rolling it if needed. Returns the
/// generation in effect. Call before starting the event loops.
#[cfg_attr(not(all(unix, feature = "upgrade")), allow(dead_code))] // used by the upgrade layer
pub(crate) fn avoid_generation(taken: Generation) -> Generation {
    loop {
        let cur = process_generation();
        if cur != taken {
            return cur;
        }
        let _ = PROCESS_GENERATION.compare_exchange(
            u32::from(cur),
            u32::from(random_generation()),
            Ordering::AcqRel,
            Ordering::Acquire,
        );
    }
}

/// The generation a connection ID routes to: its prefix, when it has the
/// length of the CIDs httpsd issues.
pub(crate) fn cid_generation(cid: &[u8]) -> Option<Generation> {
    (cid.len() == CID_LEN).then(|| Generation::from_be_bytes([cid[0], cid[1]]))
}

/// Cap on CIDs minted but not yet attributed to a connection (only reached
/// if the generator is used outside the event loop).
const MINTED_LOG_CAP: usize = 64;

/// Mints httpsd's connection IDs: [`CID_GENERATION_LEN`] bytes of
/// [`Generation`] then random bytes, [`CID_LEN`] in all.
///
/// One generator serves one event loop. Since every call into a connection
/// happens on the loop thread, the loop learns which connection a CID was
/// minted for by draining [`take_minted`](Self::take_minted) right after each
/// call — `QuicConnection` offers no way to list the CIDs it issued, and the
/// loop needs them to route by DCID.
///
/// RFC 9000 §5.1: CIDs must not let an observer correlate them with other
/// CIDs of the same connection. The random part is [`CID_LEN`] −
/// [`CID_GENERATION_LEN`] = 14 bytes from the OS CSPRNG; the generation
/// prefix is shared by every connection of a process, so an observer learns
/// only which process a CID routes to (the QUIC-LB trade-off).
pub(crate) struct CidGenerator {
    generation: Generation,
    minted: Mutex<Vec<[u8; CID_LEN]>>,
}

impl CidGenerator {
    pub(crate) fn new(generation: Generation) -> CidGenerator {
        CidGenerator {
            generation,
            minted: Mutex::new(Vec::new()),
        }
    }

    pub(crate) fn generation(&self) -> Generation {
        self.generation
    }

    /// The CIDs minted since the last call, oldest first.
    fn take_minted(&self) -> Vec<[u8; CID_LEN]> {
        std::mem::take(&mut *self.minted.lock().unwrap_or_else(|e| e.into_inner()))
    }
}

impl ConnectionIdGenerator for CidGenerator {
    fn cid_len(&self) -> usize {
        CID_LEN
    }

    fn generate(&self, out: &mut [u8]) {
        // purecrypto always hands us exactly `cid_len()` bytes.
        let split = CID_GENERATION_LEN.min(out.len());
        let (prefix, rest) = out.split_at_mut(split);
        prefix.copy_from_slice(&self.generation.to_be_bytes()[..split]);
        OsRng.fill_bytes(rest);
        if let Ok(cid) = <[u8; CID_LEN]>::try_from(&*out) {
            let mut log = self.minted.lock().unwrap_or_else(|e| e.into_inner());
            if log.len() >= MINTED_LOG_CAP {
                log.remove(0);
            }
            log.push(cid);
        }
    }
}

// ---------------------------------------------------------------------------
// Datagram classification
// ---------------------------------------------------------------------------

/// QUIC v1 and v2 wire versions (RFC 9000, RFC 9369).
const QUIC_V1: u32 = 0x0000_0001;
const QUIC_V2: u32 = 0x6b33_43cf;

/// What kind of packet leads a datagram, as far as routing cares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PacketKind {
    /// A long-header Initial or 0-RTT packet, or one of a version we don't
    /// speak: the client may still be addressing the DCID it picked itself.
    Initial,
    /// A long-header Handshake packet: addressed to a CID we issued.
    Handshake,
    /// A short-header (1-RTT) packet: addressed to a CID we issued.
    Short,
    /// Version Negotiation or Retry: only servers send those.
    ServerOnly,
}

fn packet_kind(datagram: &[u8]) -> PacketKind {
    let first = datagram.first().copied().unwrap_or(0);
    if first & 0x80 == 0 {
        return PacketKind::Short;
    }
    let Some(v) = datagram.get(1..5) else {
        return PacketKind::ServerOnly;
    };
    let version = u32::from_be_bytes([v[0], v[1], v[2], v[3]]);
    let ty = (first >> 4) & 0x3;
    // Long packet types (RFC 9000 §17.2, RFC 9369 §3.2).
    let (initial, zero_rtt, handshake) = match version {
        0 => return PacketKind::ServerOnly, // Version Negotiation
        QUIC_V1 => (0, 1, 2),
        QUIC_V2 => (1, 2, 3),
        _ => return PacketKind::Initial, // let the engine negotiate
    };
    if ty == initial || ty == zero_rtt {
        PacketKind::Initial
    } else if ty == handshake {
        PacketKind::Handshake
    } else {
        PacketKind::ServerOnly
    }
}

/// How a datagram routes, from its bytes alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Class {
    /// Empty (a loop wake-up), too short to route, or a server-only packet.
    Ignore,
    /// An Initial / 0-RTT packet (possibly opening a new connection).
    Initial,
    /// Addressed to a CID of our generation.
    Own,
    /// Addressed to a CID of another process's generation.
    Foreign(Generation),
    /// A Handshake packet whose DCID is not one of ours at all.
    Unroutable,
}

/// Classify a datagram received on the shared socket, given our generation.
pub(crate) fn classify(datagram: &[u8], own: Generation) -> Class {
    if datagram.is_empty() {
        return Class::Ignore;
    }
    let Some(dcid) = purecrypto::quic::peek_destination_cid(datagram, CID_LEN) else {
        return Class::Ignore;
    };
    match packet_kind(datagram) {
        PacketKind::ServerOnly => Class::Ignore,
        PacketKind::Initial => Class::Initial,
        PacketKind::Handshake | PacketKind::Short => match cid_generation(dcid) {
            Some(g) if g == own => Class::Own,
            Some(g) => Class::Foreign(g),
            None => Class::Unroutable,
        },
    }
}

// ---------------------------------------------------------------------------
// Forwarding / control hooks
// ---------------------------------------------------------------------------

/// A datagram one process read from the shared socket on behalf of another.
#[derive(Debug, Clone)]
#[allow(dead_code)] // `local` and `generation` describe it; routing needs neither
pub(crate) struct Forwarded {
    /// The UDP payload, as received.
    pub(crate) datagram: Vec<u8>,
    /// Where it came from (the client).
    pub(crate) peer: SocketAddr,
    /// The local address it was received on, if known.
    pub(crate) local: Option<SocketAddr>,
    /// The generation its DCID routes to (our own for a connection we
    /// exported).
    pub(crate) generation: Generation,
}

/// Called on the event-loop thread for each datagram to forward. It must not
/// block: queue the datagram (or drop it — QUIC recovers from loss).
pub(crate) type ForwardHook = Arc<dyn Fn(Forwarded) + Send + Sync>;

/// Where datagrams for other processes go.
#[derive(Clone)]
pub(crate) struct Forwarder {
    /// The foreign generations this hook reaches. Datagrams for any other
    /// foreign generation are dropped (never answered with a stateless
    /// reset). Datagrams for connections this loop exported are forwarded
    /// too, tagged with our own generation.
    pub(crate) generations: Vec<Generation>,
    pub(crate) hook: ForwardHook,
}

/// The exported state of one connection ([`export_conn`]): opaque bytes
/// carrying the connection's traffic secrets. Wiped on drop; hand it only to
/// a process as trusted as this one.
pub(crate) struct ConnBlob(Zeroizing<Vec<u8>>);

impl ConnBlob {
    /// Wrap bytes received from another process.
    #[cfg_attr(not(all(unix, feature = "upgrade")), allow(dead_code))] // used by the upgrade layer
    pub(crate) fn from_vec(bytes: Vec<u8>) -> ConnBlob {
        ConnBlob(Zeroizing::new(bytes))
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl std::fmt::Debug for ConnBlob {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ConnBlob([REDACTED; {} bytes])", self.0.len())
    }
}

enum Command {
    Inject(Forwarded),
    Import(ConnBlob, Option<Sender<Result<SocketAddr>>>),
    SetForwarder(Option<Forwarder>),
    StopReading,
    ResumeReading,
    ExportQuiescent(Sender<ConnBlob>),
    RefuseNewRequests,
    CloseAll(Sender<()>),
}

/// Steers a running event loop from any thread. Cheap to clone.
///
/// Commands are queued and the loop is woken (by a zero-length datagram sent
/// to its own socket while it reads one, else through the channel it then
/// blocks on), so they take effect within a loop iteration. Every method
/// fails with an I/O `BrokenPipe` error once the loop has exited.
#[derive(Clone)]
#[cfg_attr(not(all(unix, feature = "upgrade")), allow(dead_code))] // used by the upgrade layer
pub(crate) struct LoopHandle {
    tx: Sender<Command>,
    /// The loop's socket (a clone) and the address that reaches it.
    wake: Option<Arc<(UdpSocket, SocketAddr)>>,
    reading: Arc<AtomicBool>,
    conns: Arc<AtomicUsize>,
    generation: Generation,
}

/// The loop's end of a [`LoopHandle`]; pass it to [`run_with`].
pub(crate) struct LoopControl {
    rx: Receiver<Command>,
    reading: Arc<AtomicBool>,
    conns: Arc<AtomicUsize>,
    generation: Generation,
}

/// Create the control channel for an event loop that will run on `socket`
/// and tag its CIDs with `generation`.
#[cfg_attr(not(all(unix, feature = "upgrade")), allow(dead_code))] // used by the upgrade layer
pub(crate) fn control(socket: &UdpSocket, generation: Generation) -> (LoopHandle, LoopControl) {
    let (tx, rx) = mpsc::channel();
    let wake = socket.try_clone().ok().and_then(|s| {
        let mut addr = socket.local_addr().ok()?;
        // A wildcard-bound socket is reachable on the loopback address.
        if addr.ip().is_unspecified() {
            addr.set_ip(match addr.ip() {
                IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::LOCALHOST),
            });
        }
        Some(Arc::new((s, addr)))
    });
    let reading = Arc::new(AtomicBool::new(true));
    let conns = Arc::new(AtomicUsize::new(0));
    (
        LoopHandle {
            tx,
            wake,
            reading: Arc::clone(&reading),
            conns: Arc::clone(&conns),
            generation,
        },
        LoopControl {
            rx,
            reading,
            conns,
            generation,
        },
    )
}

#[cfg_attr(not(all(unix, feature = "upgrade")), allow(dead_code))] // used by the upgrade layer
impl LoopHandle {
    fn send(&self, cmd: Command) -> Result<()> {
        self.tx
            .send(cmd)
            .map_err(|_| Error::Io(std::io::Error::from(ErrorKind::BrokenPipe)))?;
        // Only a loop blocked in `recv_from` needs the nudge; one that stopped
        // reading blocks on the channel instead (and the socket is now the
        // other process's to read).
        if self.reading.load(Ordering::Acquire)
            && let Some(wake) = &self.wake
        {
            let _ = wake.0.send_to(&[], wake.1);
        }
        Ok(())
    }

    /// The generation the loop tags its CIDs with.
    pub(crate) fn generation(&self) -> Generation {
        self.generation
    }

    /// Connections the loop currently holds (updated every iteration).
    pub(crate) fn connection_count(&self) -> usize {
        self.conns.load(Ordering::Acquire)
    }

    /// Process a datagram another process read for us, as if it had been
    /// received on our socket. It is never forwarded again.
    pub(crate) fn inject(&self, datagram: Forwarded) -> Result<()> {
        self.send(Command::Inject(datagram))
    }

    /// Install (or with `None`, remove) the hook for datagrams of other
    /// generations.
    pub(crate) fn set_forwarder(&self, forwarder: Option<Forwarder>) -> Result<()> {
        self.send(Command::SetForwarder(forwarder))
    }

    /// Stop reading the socket: from now on the loop only sees injected
    /// datagrams, while still sending on its socket directly. For spawn mode,
    /// once the new process reads the shared socket.
    pub(crate) fn stop_reading(&self) -> Result<()> {
        self.send(Command::StopReading)
    }

    /// Read the socket again after [`stop_reading`](Self::stop_reading): the
    /// process it was left to is gone (a rolled-back upgrade).
    pub(crate) fn resume_reading(&self) -> Result<()> {
        self.send(Command::ResumeReading)
    }

    /// From now on, export every connection as soon as it is quiescent (HTTP/3
    /// and QUIC alike) and send it to `sink`; the loop forgets it at once and
    /// never processes another packet for it (later datagrams for its CIDs go
    /// to the forwarder, if any). If `sink` is gone, the connection stays.
    pub(crate) fn export_quiescent(&self, sink: Sender<ConnBlob>) -> Result<()> {
        self.send(Command::ExportQuiescent(sink))
    }

    /// Refuse new requests on every connection (reset with
    /// `H3_REQUEST_REJECTED`, which clients retry), so busy connections
    /// quiesce. Idle connections are unaffected.
    pub(crate) fn refuse_new_requests(&self) -> Result<()> {
        self.send(Command::RefuseNewRequests)
    }

    /// Close every connection the loop holds (`CONNECTION_CLOSE` with
    /// `H3_NO_ERROR`), so their clients reconnect at once instead of waiting
    /// for their idle timeout; for a handover that gives up on them. The
    /// receiver yields once the close frames were sent.
    pub(crate) fn close_all(&self) -> Result<Receiver<()>> {
        let (tx, rx) = mpsc::channel();
        self.send(Command::CloseAll(tx))?;
        Ok(rx)
    }

    /// Adopt a connection exported by another process. The receiver yields
    /// its peer address, or why the import failed.
    pub(crate) fn import(&self, blob: ConnBlob) -> Result<Receiver<Result<SocketAddr>>> {
        let (tx, rx) = mpsc::channel();
        self.send(Command::Import(blob, Some(tx)))?;
        Ok(rx)
    }
}

// ---------------------------------------------------------------------------
// Connection table
// ---------------------------------------------------------------------------

/// The first datagrams of a client whose ClientHello is not complete yet
/// (held only while choosing its certificate).
struct PendingInitial {
    since: Instant,
    datagrams: Vec<Vec<u8>>,
}

/// Cap on clients whose first datagrams are held at once. Each holds at most
/// [`SNI_PROBE_MAX`] datagrams of at most [`RECV_BUF`] bytes, so the table is
/// bounded (~8 MiB) even under a flood of spoofed Initials.
const MAX_PENDING_INITIALS: usize = 1024;
/// How long held datagrams wait for the rest of their ClientHello. The rest
/// normally arrives right behind the first datagram.
const PENDING_INITIAL_TTL: Duration = Duration::from_secs(2);

/// QUIC datagrams must fit a conservative MTU; 1350 is the usual safe ceiling,
/// we read into a slightly larger buffer.
const RECV_BUF: usize = 2048;
/// Fallback poll interval when no connection has a pending timer.
const IDLE_POLL: Duration = Duration::from_millis(200);
/// Poll interval while some response body is streaming. A blocking UDP read
/// can't be interrupted by a producer, so the loop checks back this often and
/// services connections whose stream signalled new data.
const STREAM_POLL: Duration = Duration::from_millis(10);
/// Poll interval once a handover is in progress (a command arrived), as a
/// backstop for a lost wake-up datagram. Before that, a loop with a control
/// channel polls at [`IDLE_POLL`] at least.
const CONTROL_POLL: Duration = Duration::from_millis(20);
/// Hard cap on concurrently-tracked QUIC connections. UDP source addresses are
/// trivially spoofable, so an unbounded table is a memory-exhaustion
/// vector: an attacker can send one Initial each from a flood of forged
/// addresses. Address validation / anti-amplification (RFC 9000 §8.1, the 3×
/// send limit and Retry) is enforced inside the purecrypto QUIC library, so a
/// spoofed Initial cannot make us reflect traffic; here we only bound the
/// amount of per-connection state we are willing to hold. Past the cap, new
/// Initials are dropped without allocating state (after first trying to evict a
/// closed or stuck/half-open connection).
const MAX_CONNS: usize = 4096;
/// Backstop idle timeout for sweeping connections out of the table. The
/// library also closes idle connections via the negotiated `max_idle_timeout`
/// (30s here) — this independent sweep guarantees state is reclaimed even for
/// connections that never make progress (e.g. a handshake that stalls).
const CONN_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// HTTP/3 `H3_NO_ERROR` (RFC 9114 §8.1): the application close code for a
/// connection closed on purpose.
const H3_NO_ERROR: u64 = 0x100;
/// CIDs remembered per connection for routing. We advertise
/// `active_connection_id_limit = 2`, so a client holds at most two of ours at
/// once; older (retired) ones are forgotten first.
const MAX_CIDS_PER_CONN: usize = 8;
/// Cap on CIDs remembered for connections this loop exported.
const MAX_EXPORTED_CIDS: usize = MAX_CONNS * MAX_CIDS_PER_CONN;

struct Conn {
    quic: QuicConnection,
    h3: H3Conn,
    /// When this connection's `QuicConnection` was constructed (or imported).
    /// The purecrypto timer API works in durations measured from that point
    /// (both `next_timeout()` and `on_timeout()`), so we anchor deadlines to
    /// this.
    created_at: Instant,
    /// When the next loss-recovery timer should fire.
    deadline: Option<Instant>,
    /// Last time we received a datagram for this connection (for the idle sweep).
    last_seen: Instant,
    /// The client's first datagrams, kept while its SNI is unknown: a
    /// ClientHello with a post-quantum key share spans two datagrams.
    sni_probe: Option<Vec<Vec<u8>>>,
    /// The client's current address.
    peer: SocketAddr,
    /// The SNI, once known (carried across a handover).
    server_name: Option<String>,
    /// The connection IDs the client may address us by: the DCID of its
    /// first Initial, then every CID we minted for it, oldest first.
    cids: VecDeque<Vec<u8>>,
}

/// Datagrams kept for the SNI peek before giving up on it.
const SNI_PROBE_MAX: usize = 4;

type ConnKey = u64;

/// The connections of one loop, indexed by connection ID and by address.
#[derive(Default)]
struct Table {
    next: ConnKey,
    conns: HashMap<ConnKey, Conn>,
    by_addr: HashMap<SocketAddr, ConnKey>,
    by_cid: HashMap<Vec<u8>, ConnKey>,
}

impl Table {
    fn len(&self) -> usize {
        self.conns.len()
    }

    fn keys(&self) -> Vec<ConnKey> {
        self.conns.keys().copied().collect()
    }

    fn insert(&mut self, conn: Conn) -> ConnKey {
        let key = self.next;
        self.next += 1;
        self.by_addr.insert(conn.peer, key);
        for cid in &conn.cids {
            self.by_cid.insert(cid.clone(), key);
        }
        self.conns.insert(key, conn);
        key
    }

    fn remove(&mut self, key: ConnKey) -> Option<Conn> {
        let conn = self.conns.remove(&key)?;
        if self.by_addr.get(&conn.peer) == Some(&key) {
            self.by_addr.remove(&conn.peer);
        }
        for cid in &conn.cids {
            if self.by_cid.get(cid) == Some(&key) {
                self.by_cid.remove(cid);
            }
        }
        Some(conn)
    }

    fn add_cid(&mut self, key: ConnKey, cid: Vec<u8>) {
        let Some(conn) = self.conns.get_mut(&key) else {
            return;
        };
        if conn.cids.contains(&cid) {
            return;
        }
        conn.cids.push_back(cid.clone());
        self.by_cid.insert(cid, key);
        while conn.cids.len() > MAX_CIDS_PER_CONN {
            if let Some(old) = conn.cids.pop_front()
                && self.by_cid.get(&old) == Some(&key)
            {
                self.by_cid.remove(&old);
            }
        }
    }

    /// Follow a client to a new address (QUIC connection migration).
    fn set_peer(&mut self, key: ConnKey, addr: SocketAddr) {
        let Some(conn) = self.conns.get_mut(&key) else {
            return;
        };
        if conn.peer == addr {
            return;
        }
        if self.by_addr.get(&conn.peer) == Some(&key) {
            self.by_addr.remove(&conn.peer);
        }
        conn.peer = addr;
        self.by_addr.insert(addr, key);
    }

    fn retain(&mut self, keep: impl Fn(&Conn) -> bool) {
        let dead: Vec<ConnKey> = self
            .conns
            .iter()
            .filter(|(_, c)| !keep(c))
            .map(|(k, _)| *k)
            .collect();
        for key in dead {
            self.remove(key);
        }
    }

    /// Reclaim one connection to make room at the cap. Prefers a connection
    /// that is already closed, then the least-recently-active half-open
    /// (handshake not complete) connection, and finally the overall
    /// least-recently-active one. Returns whether a connection was removed.
    fn evict_one(&mut self) -> bool {
        let closed = self
            .conns
            .iter()
            .find(|(_, c)| c.quic.is_closed())
            .map(|(k, _)| *k);
        let half_open = || {
            self.conns
                .iter()
                .filter(|(_, c)| !c.quic.is_handshake_complete())
                .min_by_key(|(_, c)| c.last_seen)
                .map(|(k, _)| *k)
        };
        let oldest = || {
            self.conns
                .iter()
                .min_by_key(|(_, c)| c.last_seen)
                .map(|(k, _)| *k)
        };
        match closed.or_else(half_open).or_else(oldest) {
            Some(key) => self.remove(key).is_some(),
            None => false,
        }
    }
}

/// The connection info attached to every HTTP/3 request.
fn h3_conn_info(
    peer: SocketAddr,
    local: Option<SocketAddr>,
    server_name: Option<String>,
) -> Arc<ConnInfo> {
    Arc::new(
        ConnInfo::new()
            .with_peer_addr(Some(peer))
            .with_local_addr(local)
            .with_secure(true)
            .with_tls_version(Some("TLSv1.3"))
            .with_alpn(Some(b"h3".to_vec()))
            .with_server_name(server_name),
    )
}

/// Build the HTTP/3 side of a connection: limits, connection info, waker.
fn attach_h3(
    h3: &mut H3Conn,
    peer: SocketAddr,
    local: Option<SocketAddr>,
    server_name: Option<String>,
    stream_dirty: &Arc<AtomicBool>,
) {
    h3.set_conn_info(h3_conn_info(peer, local, server_name));
    let dirty = Arc::clone(stream_dirty);
    h3.set_waker(move || dirty.store(true, Ordering::Release));
}

// ---------------------------------------------------------------------------
// Export / import
// ---------------------------------------------------------------------------

/// Leading magic of [`export_conn`]'s blob ("HttpSD Quic").
const BLOB_MAGIC: &[u8; 4] = b"HSDQ";
/// Format version of [`export_conn`]'s blob. Bump on any layout change; an
/// importer rejects versions it does not know.
const BLOB_VERSION: u16 = 1;

fn handover_err(why: impl std::fmt::Display) -> Error {
    Error::Upgrade(format!("quic handover: {why}"))
}

/// The fields of an exported connection blob.
struct BlobParts<'a> {
    peer: SocketAddr,
    server_name: Option<String>,
    cids: Vec<Vec<u8>>,
    h3: &'a [u8],
    quic: &'a [u8],
}

/// Layout (all integers big-endian):
///
/// ```text
/// "HSDQ" | u16 version (1) | u8 CID_LEN
/// | peer: u8 family (4|6), address, u16 port [, u32 flowinfo, u32 scope_id]
/// | server name: u8 present, [u16 len, UTF-8]
/// | u8 count, count × (u8 len, CID)
/// | u16 len, H3 state | u32 len, QUIC state
/// ```
fn encode_blob(parts: &BlobParts<'_>) -> Result<ConnBlob> {
    let mut out = Zeroizing::new(Vec::with_capacity(64 + parts.h3.len() + parts.quic.len()));
    out.extend_from_slice(BLOB_MAGIC);
    out.extend_from_slice(&BLOB_VERSION.to_be_bytes());
    out.push(CID_LEN as u8);
    match parts.peer {
        SocketAddr::V4(a) => {
            out.push(4);
            out.extend_from_slice(&a.ip().octets());
            out.extend_from_slice(&a.port().to_be_bytes());
        }
        SocketAddr::V6(a) => {
            out.push(6);
            out.extend_from_slice(&a.ip().octets());
            out.extend_from_slice(&a.port().to_be_bytes());
            out.extend_from_slice(&a.flowinfo().to_be_bytes());
            out.extend_from_slice(&a.scope_id().to_be_bytes());
        }
    }
    match &parts.server_name {
        Some(name) => {
            let len = u16::try_from(name.len()).map_err(|_| handover_err("server name"))?;
            out.push(1);
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(name.as_bytes());
        }
        None => out.push(0),
    }
    let cids: Vec<&Vec<u8>> = parts.cids.iter().filter(|c| c.len() <= 20).collect();
    out.push(u8::try_from(cids.len()).map_err(|_| handover_err("too many CIDs"))?);
    for cid in cids {
        out.push(cid.len() as u8);
        out.extend_from_slice(cid);
    }
    let h3_len = u16::try_from(parts.h3.len()).map_err(|_| handover_err("h3 state"))?;
    out.extend_from_slice(&h3_len.to_be_bytes());
    out.extend_from_slice(parts.h3);
    let quic_len = u32::try_from(parts.quic.len()).map_err(|_| handover_err("quic state"))?;
    out.extend_from_slice(&quic_len.to_be_bytes());
    out.extend_from_slice(parts.quic);
    Ok(ConnBlob(out))
}

fn decode_blob(blob: &[u8]) -> Result<BlobParts<'_>> {
    struct Rd<'a>(&'a [u8]);
    impl<'a> Rd<'a> {
        fn take(&mut self, n: usize) -> Result<&'a [u8]> {
            if self.0.len() < n {
                return Err(handover_err("truncated connection state"));
            }
            let (head, rest) = self.0.split_at(n);
            self.0 = rest;
            Ok(head)
        }
        fn u8(&mut self) -> Result<u8> {
            Ok(self.take(1)?[0])
        }
        fn u16(&mut self) -> Result<u16> {
            let b = self.take(2)?;
            Ok(u16::from_be_bytes([b[0], b[1]]))
        }
        fn u32(&mut self) -> Result<u32> {
            let b = self.take(4)?;
            Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
        }
    }

    let mut r = Rd(blob);
    if r.take(BLOB_MAGIC.len()).ok() != Some(&BLOB_MAGIC[..]) {
        return Err(handover_err("not an httpsd QUIC connection state"));
    }
    let version = r.u16()?;
    if version != BLOB_VERSION {
        return Err(handover_err(format_args!(
            "unsupported connection state format version {version}"
        )));
    }
    let cid_len = r.u8()?;
    if usize::from(cid_len) != CID_LEN {
        return Err(handover_err(format_args!(
            "connection ID length {cid_len}, this build uses {CID_LEN}"
        )));
    }
    let peer = match r.u8()? {
        4 => {
            let ip: [u8; 4] = r.take(4)?.try_into().unwrap_or_default();
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::from(ip), r.u16()?))
        }
        6 => {
            let ip: [u8; 16] = r.take(16)?.try_into().unwrap_or_default();
            let port = r.u16()?;
            let flow = r.u32()?;
            let scope = r.u32()?;
            SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::from(ip), port, flow, scope))
        }
        _ => return Err(handover_err("bad peer address")),
    };
    let server_name = match r.u8()? {
        0 => None,
        1 => {
            let len = usize::from(r.u16()?);
            let name =
                std::str::from_utf8(r.take(len)?).map_err(|_| handover_err("bad server name"))?;
            Some(name.to_owned())
        }
        _ => return Err(handover_err("bad server name flag")),
    };
    let count = r.u8()?;
    let mut cids = Vec::with_capacity(usize::from(count));
    for _ in 0..count {
        let len = usize::from(r.u8()?);
        if len > 20 {
            return Err(handover_err("bad connection ID"));
        }
        cids.push(r.take(len)?.to_vec());
    }
    let h3_len = usize::from(r.u16()?);
    let h3 = r.take(h3_len)?;
    let quic_len = r.u32()? as usize;
    let quic = r.take(quic_len)?;
    if !r.0.is_empty() {
        return Err(handover_err("trailing bytes in connection state"));
    }
    Ok(BlobParts {
        peer,
        server_name,
        cids,
        h3,
        quic,
    })
}

/// Export a quiescent connection — QUIC and HTTP/3 state, peer address, SNI
/// and the connection IDs routing to it — as one versioned blob for
/// [`import_conn`] in another process. Fails (leaving the connection
/// untouched) unless both layers are quiescent; the caller retries later.
/// Once the blob is handed over, the caller must drop the connection and never
/// process another packet for it.
fn export_conn(conn: &Conn) -> Result<ConnBlob> {
    let h3 = conn.h3.export_state()?;
    let quic = conn.quic.export_established().map_err(qerr)?;
    encode_blob(&BlobParts {
        peer: conn.quic.peer_address().unwrap_or(conn.peer),
        server_name: conn.server_name.clone(),
        cids: conn.cids.iter().cloned().collect(),
        h3: &h3,
        quic: quic.as_bytes(),
    })
}

/// Rebuild a connection exported by [`export_conn`]. The importing loop's
/// `generator` mints the connection's future CIDs (its length must match:
/// [`CID_LEN`] is a protocol constant). Rejects a blob of an unknown format
/// version, a corrupted one, or one from a build with another CID length.
fn import_conn(
    blob: &[u8],
    generator: &Arc<CidGenerator>,
    cfg: &SessionConfig,
    local: Option<SocketAddr>,
    stream_dirty: &Arc<AtomicBool>,
) -> Result<Conn> {
    let parts = decode_blob(blob)?;
    // No handshake runs on import, so no TLS identity is needed: the config
    // only supplies the CID generator (the stateless-reset key travels in the
    // QUIC state, the transport parameters too).
    let mut qcfg = QuicConfig::default();
    qcfg.connection_id_generator = Some(Arc::clone(generator) as Arc<dyn ConnectionIdGenerator>);
    let now = Instant::now();
    let mut quic = QuicConnection::import_established(parts.quic, &qcfg, now).map_err(qerr)?;
    quic.set_now_secs(unix_secs());
    let mut h3 = H3Conn::import_state(parts.h3, cfg.limits, cfg.server_name.clone())?;
    let peer = quic.peer_address().unwrap_or(parts.peer);
    attach_h3(
        &mut h3,
        peer,
        local,
        parts.server_name.clone(),
        stream_dirty,
    );
    Ok(Conn {
        quic,
        h3,
        created_at: now,
        deadline: None,
        last_seen: now,
        sni_probe: None,
        peer,
        server_name: parts.server_name,
        cids: parts.cids.into_iter().collect(),
    })
}

// ---------------------------------------------------------------------------
// The event loop
// ---------------------------------------------------------------------------

/// Where [`Loop::route`] sends a datagram.
#[derive(Debug, PartialEq, Eq)]
enum Dest {
    Drop,
    Forward(Generation),
    Conn(ConnKey),
    New,
}

/// The state of one QUIC event loop.
struct Loop {
    socket: UdpSocket,
    local: Option<SocketAddr>,
    cfg: SessionConfig,
    certs: CertSource,
    table: Table,
    pending: HashMap<SocketAddr, PendingInitial>,
    /// Set by stream-body producers (through each H3Conn's waker).
    stream_dirty: Arc<AtomicBool>,
    cids: Arc<CidGenerator>,
    forwarder: Option<Forwarder>,
    /// CIDs of connections handed to another process.
    exported: HashSet<Vec<u8>>,
    export_sink: Option<Sender<ConnBlob>>,
    reading: bool,
    refuse_new: bool,
    /// A handover command arrived: poll at [`CONTROL_POLL`] at least.
    upgrading: bool,
}

impl Loop {
    fn new(
        socket: UdpSocket,
        cfg: SessionConfig,
        certs: CertSource,
        generation: Generation,
    ) -> Loop {
        Loop {
            local: socket.local_addr().ok(),
            socket,
            cfg,
            certs,
            table: Table::default(),
            pending: HashMap::new(),
            stream_dirty: Arc::new(AtomicBool::new(false)),
            cids: Arc::new(CidGenerator::new(generation)),
            forwarder: None,
            exported: HashSet::new(),
            export_sink: None,
            reading: true,
            refuse_new: false,
            upgrading: false,
        }
    }

    fn generation(&self) -> Generation {
        self.cids.generation()
    }

    /// How long to block for input: until the soonest timer, at most the
    /// idle interval (shorter while streaming or handing over).
    fn wait(&self) -> Duration {
        let now = Instant::now();
        let mut wait = self
            .table
            .conns
            .values()
            .filter_map(|c| c.deadline)
            .map(|d| d.saturating_duration_since(now))
            .min()
            .unwrap_or(IDLE_POLL)
            .max(Duration::from_millis(1));
        if self.table.conns.values().any(|c| c.h3.is_streaming()) {
            wait = wait.min(STREAM_POLL);
        }
        if self.upgrading {
            wait = wait.min(CONTROL_POLL);
        }
        wait
    }

    fn command(&mut self, cmd: Command) {
        self.upgrading = true;
        match cmd {
            Command::Inject(f) => {
                if let Err(e) = self.on_datagram(f.peer, &f.datagram, true)
                    && cfg!(debug_assertions)
                {
                    eprintln!("httpsd: h3 connection error from {}: {e}", f.peer);
                }
            }
            Command::Import(blob, reply) => {
                let result = self.import(blob.as_bytes());
                if let Err(e) = &result {
                    eprintln!("httpsd: h3: importing a connection failed: {e}");
                }
                if let Some(reply) = reply {
                    let _ = reply.send(result);
                }
            }
            Command::SetForwarder(f) => self.forwarder = f,
            Command::StopReading => self.reading = false,
            Command::ResumeReading => self.reading = true,
            Command::ExportQuiescent(sink) => self.export_sink = Some(sink),
            Command::RefuseNewRequests => {
                self.refuse_new = true;
                for conn in self.table.conns.values_mut() {
                    conn.h3.refuse_new_requests();
                }
            }
            Command::CloseAll(done) => {
                for key in self.table.keys() {
                    let _ = self.drive(key, |conn| conn.quic.close(H3_NO_ERROR, b"").map_err(qerr));
                }
                let _ = done.send(());
            }
        }
    }

    /// Decide who handles a datagram. `injected` datagrams were forwarded to
    /// us by another process and are never forwarded again.
    fn route(&self, peer: SocketAddr, data: &[u8], injected: bool) -> Dest {
        if data.is_empty() {
            return Dest::Drop; // a wake-up
        }
        let Some(dcid) = purecrypto::quic::peek_destination_cid(data, CID_LEN) else {
            return Dest::Drop;
        };
        if let Some(&key) = self.table.by_cid.get(dcid) {
            return Dest::Conn(key);
        }
        let forwards = |g: Generation| {
            !injected
                && self
                    .forwarder
                    .as_ref()
                    .is_some_and(|f| f.generations.contains(&g))
        };
        if self.exported.contains(dcid) {
            // Handed over: never process it here again.
            return if !injected && self.forwarder.is_some() {
                Dest::Forward(self.generation())
            } else {
                Dest::Drop
            };
        }
        match classify(data, self.generation()) {
            Class::Ignore => Dest::Drop,
            Class::Initial => match cid_generation(dcid) {
                // A client's retransmitted Initial / 0-RTT for a handshake the
                // other process is running. (A brand-new client's random DCID
                // looks like this with probability 2^-16 while a forwarder is
                // set; the other process then serves it.)
                Some(g) if g != self.generation() && forwards(g) => Dest::Forward(g),
                _ => Dest::New,
            },
            // Ours but not tracked (or not tracked any more): fall back to the
            // client's address, as before CID routing.
            Class::Own | Class::Unroutable => match self.table.by_addr.get(&peer) {
                Some(&key) => Dest::Conn(key),
                None => Dest::Drop,
            },
            // Another process's connection: forward it, or drop it — never
            // answer with a stateless reset, the connection is alive elsewhere.
            Class::Foreign(g) if forwards(g) => Dest::Forward(g),
            Class::Foreign(_) => Dest::Drop,
        }
    }

    /// Handle one datagram from `peer` (read from the socket, or injected).
    /// An `Err` means the connection it belonged to failed and was dropped.
    fn on_datagram(&mut self, peer: SocketAddr, data: &[u8], injected: bool) -> Result<()> {
        match self.route(peer, data, injected) {
            Dest::Drop => Ok(()),
            Dest::Forward(generation) => {
                if let Some(f) = &self.forwarder {
                    (f.hook)(Forwarded {
                        datagram: data.to_vec(),
                        peer,
                        local: self.local,
                        generation,
                    });
                }
                Ok(())
            }
            Dest::Conn(key) => {
                if let Some(conn) = self.table.conns.get_mut(&key) {
                    probe_sni(self.local, peer, conn, data);
                }
                self.feed(key, peer, &[data])
            }
            Dest::New => self.open(peer, data),
        }
    }

    /// Open a new connection from a client's Initial (choosing its
    /// certificate from the SNI first, which may need more datagrams).
    fn open(&mut self, peer: SocketAddr, data: &[u8]) -> Result<()> {
        // Pick the certificate from the Initial's SNI, together with any
        // earlier datagrams of an incomplete ClientHello.
        let mut held = self
            .pending
            .remove(&peer)
            .map(|p| p.datagrams)
            .unwrap_or_default();
        held.push(data.to_vec());
        if held.len() > SNI_PROBE_MAX {
            held.remove(0);
        }
        let refs: Vec<&[u8]> = held.iter().map(Vec::as_slice).collect();
        let (acceptor, server_name) = match self.certs.acceptor_for(peer, &refs) {
            Choice::Ready(acceptor, server_name) => (acceptor, server_name),
            Choice::NeedMore => {
                hold_initial(&mut self.pending, peer, held);
                return Ok(());
            }
            Choice::Drop => return Ok(()),
        };
        // Bound the connection table so spoofed source addresses can't exhaust
        // memory. At the cap, try to reclaim a closed/stuck connection; if none
        // can be reclaimed, drop this Initial without allocating any state.
        if self.table.len() >= MAX_CONNS && !self.table.evict_one() {
            return Ok(());
        }
        let mut qcfg = acceptor.quic_config()?;
        qcfg.connection_id_generator =
            Some(Arc::clone(&self.cids) as Arc<dyn ConnectionIdGenerator>);
        let quic = QuicConnection::server(qcfg).map_err(qerr)?;
        let mut h3 = H3Conn::new(self.cfg.limits, self.cfg.server_name.clone());
        if self.refuse_new {
            h3.refuse_new_requests();
        }
        // With a static cert the connection starts before the SNI is known;
        // keep peeking at the next datagrams for it.
        let sni_probe = server_name.is_none().then(|| held.clone());
        attach_h3(
            &mut h3,
            peer,
            self.local,
            server_name.clone(),
            &self.stream_dirty,
        );
        // The client keeps addressing its first Initials (and 0-RTT) to the
        // DCID it picked, until it learns ours.
        let odcid = purecrypto::quic::peek_destination_cid(data, CID_LEN)
            .map(<[u8]>::to_vec)
            .into_iter()
            .collect();
        let now = Instant::now();
        let key = self.table.insert(Conn {
            quic,
            h3,
            created_at: now,
            deadline: None,
            last_seen: now,
            sni_probe,
            peer,
            server_name,
            cids: odcid,
        });
        self.claim_minted(key);
        let refs: Vec<&[u8]> = held.iter().map(Vec::as_slice).collect();
        self.feed(key, peer, &refs)
    }

    /// Feed datagrams to a connection and service it. On error the
    /// connection is dropped.
    fn feed(&mut self, key: ConnKey, peer: SocketAddr, datagrams: &[&[u8]]) -> Result<()> {
        let result = self.drive(key, |conn| {
            conn.last_seen = Instant::now();
            conn.quic.set_now_secs(unix_secs());
            for dg in datagrams {
                conn.quic.feed_datagram_from(peer, dg).map_err(qerr)?;
            }
            Ok(())
        });
        if result.is_err() {
            self.table.remove(key);
        }
        result
    }

    /// Run `f` on a connection, then service it, follow a change of client
    /// address and record any CIDs minted meanwhile.
    fn drive(&mut self, key: ConnKey, f: impl FnOnce(&mut Conn) -> Result<()>) -> Result<()> {
        let Some(conn) = self.table.conns.get_mut(&key) else {
            return Ok(());
        };
        let result = f(conn).and_then(|()| service(&self.socket, conn, &self.cfg));
        let addr = conn.quic.peer_address();
        if let Some(addr) = addr {
            self.table.set_peer(key, addr);
        }
        self.claim_minted(key);
        result
    }

    /// Attribute the CIDs minted since the last call to `key`'s connection
    /// (every mint happens inside a call into one connection, on this thread).
    fn claim_minted(&mut self, key: ConnKey) {
        for cid in self.cids.take_minted() {
            self.table.add_cid(key, cid.to_vec());
        }
    }

    /// Adopt an exported connection (see [`import_conn`]) and send whatever
    /// it owes the peer (typically an ACK).
    fn import(&mut self, blob: &[u8]) -> Result<SocketAddr> {
        let conn = import_conn(blob, &self.cids, &self.cfg, self.local, &self.stream_dirty)?;
        if self.table.len() >= MAX_CONNS && !self.table.evict_one() {
            return Err(handover_err("connection table full"));
        }
        let mut conn = conn;
        if self.refuse_new {
            conn.h3.refuse_new_requests();
        }
        let peer = conn.peer;
        for cid in &conn.cids {
            self.exported.remove(cid);
        }
        let key = self.table.insert(conn);
        self.claim_minted(key);
        let _ = self.drive(key, |_| Ok(()));
        Ok(peer)
    }

    /// Fire due timers, service streaming bodies, export what can be, and
    /// reap dead connections.
    fn tick(&mut self) {
        let now = Instant::now();
        let due: Vec<ConnKey> = self
            .table
            .conns
            .iter()
            .filter(|(_, c)| c.deadline.is_some_and(|d| d <= now))
            .map(|(k, _)| *k)
            .collect();
        for key in due {
            // `on_timeout()` expects the elapsed duration since this
            // connection's construction, so measure from its own `created_at`.
            let _ = self.drive(key, |conn| {
                conn.quic
                    .on_timeout(now.saturating_duration_since(conn.created_at));
                Ok(())
            });
        }
        if self.stream_dirty.swap(false, Ordering::AcqRel) {
            let streaming: Vec<ConnKey> = self
                .table
                .conns
                .iter()
                .filter(|(_, c)| c.h3.is_streaming())
                .map(|(k, _)| *k)
                .collect();
            for key in streaming {
                let _ = self.drive(key, |_| Ok(()));
            }
        }
        self.export_quiescent();
        // Reap closed connections, plus any that have been idle past the
        // backstop timeout (covers half-open / stalled handshakes that an
        // attacker could otherwise pile up faster than they expire).
        let now = Instant::now();
        self.table.retain(|c| {
            !c.quic.is_closed() && now.saturating_duration_since(c.last_seen) < CONN_IDLE_TIMEOUT
        });
        self.pending
            .retain(|_, p| now.saturating_duration_since(p.since) < PENDING_INITIAL_TTL);
    }

    /// When exporting, hand every quiescent connection to the sink and forget
    /// it.
    fn export_quiescent(&mut self) {
        let Some(sink) = self.export_sink.clone() else {
            return;
        };
        for key in self.table.keys() {
            let Some(conn) = self.table.conns.get(&key) else {
                continue;
            };
            if !conn.h3.is_quiescent() {
                continue;
            }
            let Ok(blob) = export_conn(conn) else {
                continue; // QUIC still busy; retry next tick
            };
            if sink.send(blob).is_err() {
                // Nobody to hand connections to any more: keep serving them.
                self.export_sink = None;
                return;
            }
            if let Some(conn) = self.table.remove(key) {
                for cid in conn.cids {
                    if self.exported.len() < MAX_EXPORTED_CIDS {
                        self.exported.insert(cid);
                    }
                }
            }
        }
    }

    /// Best-effort flush of queued datagrams, without blocking.
    fn flush_all(&mut self) {
        for conn in self.table.conns.values_mut() {
            let peer = conn.quic.peer_address().unwrap_or(conn.peer);
            loop {
                let dg = conn.quic.pop_datagram();
                if dg.is_empty() || self.socket.send_to(&dg, peer).is_err() {
                    break;
                }
            }
        }
    }
}

/// Serve HTTP/3 on `socket` until `shutdown` or a fatal socket error;
/// steerable through the [`LoopHandle`] paired with `control`, if any (see
/// [`control`]). The loop tags its CIDs with the control's generation, or
/// [`process_generation`] without one.
pub(crate) fn run_with(
    socket: UdpSocket,
    cfg: SessionConfig,
    certs: CertSource,
    ready: Option<Sender<()>>,
    shutdown: Shutdown,
    control: Option<LoopControl>,
) -> Result<()> {
    // The UDP socket is bound; signal readiness before entering the event loop so
    // an external coordinator may drop privileges.
    if let Some(ready) = ready {
        let _ = ready.send(());
    }
    let generation = control
        .as_ref()
        .map_or_else(process_generation, |c| c.generation);
    let mut lp = Loop::new(socket, cfg, certs, generation);
    let mut buf = [0u8; RECV_BUF];

    loop {
        // Graceful shutdown: stop the loop and return. This is best-effort — a
        // full QUIC CONNECTION_CLOSE drain (notifying every peer) is a future
        // improvement; for now H3 clients fall back to TCP or retry. We do flush
        // any already-queued outbound datagrams once, without blocking, so
        // responses in flight get one last chance to leave.
        if shutdown.is_triggered() {
            lp.flush_all();
            return Ok(());
        }

        if let Some(c) = &control {
            for cmd in c.rx.try_iter() {
                lp.command(cmd);
            }
            c.reading.store(lp.reading, Ordering::Release);
        }

        let mut wait = lp.wait();
        if control.is_some() {
            // A command's wake-up datagram can be lost: during a spawn
            // handover the new process reads the same socket and may take it
            // (and a connection's next timer can be tens of seconds away).
            // Check the channel at least this often anyway.
            wait = wait.min(IDLE_POLL);
        }
        if lp.reading {
            lp.socket.set_read_timeout(Some(wait)).ok();
            match lp.socket.recv_from(&mut buf) {
                Ok((n, peer)) => {
                    if let Err(e) = lp.on_datagram(peer, &buf[..n], false)
                        && cfg!(debug_assertions)
                    {
                        eprintln!("httpsd: h3 connection error from {peer}: {e}");
                    }
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut => {}
                Err(e) => return Err(Error::Io(e)),
            }
        } else if let Some(c) = &control {
            // Not reading the socket (another process does): wait for
            // injected datagrams and other commands instead.
            match c.rx.recv_timeout(wait) {
                Ok(cmd) => lp.command(cmd),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => std::thread::sleep(wait),
            }
        }

        lp.tick();
        if let Some(c) = &control {
            c.conns.store(lp.table.len(), Ordering::Release);
        }
    }
}

/// Keep a client's first datagrams until the rest of its ClientHello arrives.
/// At the cap, the oldest held client is dropped (it falls back to retrying).
fn hold_initial(
    pending: &mut HashMap<SocketAddr, PendingInitial>,
    peer: SocketAddr,
    datagrams: Vec<Vec<u8>>,
) {
    if pending.len() >= MAX_PENDING_INITIALS {
        let oldest = pending
            .iter()
            .min_by_key(|(_, p)| p.since)
            .map(|(peer, _)| *peer);
        if let Some(oldest) = oldest {
            pending.remove(&oldest);
        }
    }
    let since = Instant::now();
    pending.insert(peer, PendingInitial { since, datagrams });
}

/// Retry the SNI peek with this datagram added to the ones kept so far, until
/// it succeeds, the handshake completes, or enough datagrams were tried.
fn probe_sni(local: Option<SocketAddr>, peer: SocketAddr, conn: &mut Conn, data: &[u8]) {
    let Some(probe) = conn.sni_probe.as_mut() else {
        return;
    };
    if conn.quic.is_handshake_complete() || probe.len() >= SNI_PROBE_MAX {
        conn.sni_probe = None;
        return;
    }
    probe.push(data.to_vec());
    let refs: Vec<&[u8]> = probe.iter().map(Vec::as_slice).collect();
    if let Ok(Some(info)) = purecrypto::quic::peek_initial_sni_datagrams(&refs) {
        conn.sni_probe = None;
        if info.server_name.is_some() {
            conn.server_name.clone_from(&info.server_name);
            conn.h3
                .set_conn_info(h3_conn_info(peer, local, info.server_name));
        }
    }
}

/// Run the HTTP/3 engine, flush outbound datagrams, and refresh the timer.
fn service(socket: &UdpSocket, conn: &mut Conn, cfg: &SessionConfig) -> Result<()> {
    conn.h3.drive(&mut conn.quic, cfg)?;
    let peer = conn.quic.peer_address().unwrap_or(conn.peer);
    loop {
        let dg = conn.quic.pop_datagram();
        if dg.is_empty() {
            break;
        }
        socket.send_to(&dg, peer)?;
    }
    // Path validation probes for an address the client is migrating to.
    while let Some((addr, dg)) = conn.quic.pop_offpath_datagram() {
        socket.send_to(&dg, addr)?;
    }
    // `next_timeout()` returns a duration measured from the connection's
    // construction (not from now), so anchor the absolute deadline to
    // `created_at`. Anchoring to `Instant::now()` would push the deadline
    // further out as the connection ages, so PTO/idle timers would never fire.
    conn.deadline = conn.quic.next_timeout().map(|d| conn.created_at + d);
    Ok(())
}

fn unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn qerr<E: std::fmt::Debug>(e: E) -> Error {
    Error::Tls(format!("quic: {e:?}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::RecvTimeoutError;
    use std::thread::JoinHandle;

    use compcol::hpack::HeaderField;
    use compcol::qpack::{QpackDecoder, QpackEncoder};

    /// A purecrypto QUIC client config (no certificate verification).
    #[allow(clippy::field_reassign_with_default)] // QuicConfig is non-exhaustive
    fn client_config(server_name: &str) -> QuicConfig {
        let tls = purecrypto::tls::Config::builder()
            .rng(Arc::new(purecrypto::rng::OsRng))
            .tls_only()
            .server_name(server_name)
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

    /// A real client first flight from purecrypto's QUIC client. It offers a
    /// post-quantum key share, so its ClientHello spans two datagrams — like
    /// curl and current browsers.
    fn client_flight(server_name: &str) -> Vec<Vec<u8>> {
        let mut client = QuicConnection::client(client_config(server_name), server_name).unwrap();
        let mut flight = Vec::new();
        loop {
            let dg = client.pop_datagram();
            if dg.is_empty() {
                break;
            }
            flight.push(dg);
        }
        assert_eq!(flight.len(), 2, "expected a two-datagram ClientHello");
        flight
    }

    fn session(tag: &'static str) -> SessionConfig {
        SessionConfig::new(Arc::new(move |req: &crate::proto::Request| {
            crate::proto::Response::text(format!("{tag}:{}", req.path()))
        }))
    }

    fn static_certs() -> CertSource {
        let acceptor = TlsAcceptor::self_signed(&["localhost"]).unwrap();
        CertSource::Static(ReloadableAcceptor::fixed(acceptor))
    }

    #[cfg(feature = "acme")]
    #[allow(clippy::field_reassign_with_default)] // AcmeConfig is non-exhaustive
    fn acme_source() -> CertSource {
        let dir = std::env::temp_dir().join(format!("httpsd-quic-test-{}", std::process::id()));
        let mut cfg = crate::acme::AcmeConfig::default();
        cfg.cert_dir = Some(dir);
        CertSource::Acme(AcmeManager::new(cfg).unwrap())
    }

    fn loopback_socket() -> UdpSocket {
        UdpSocket::bind("127.0.0.1:0").unwrap()
    }

    /// A short-header datagram addressed to a CID of `generation`.
    fn short_datagram(generation: Generation) -> Vec<u8> {
        let mut dg = vec![0x40];
        let mut cid = [0u8; CID_LEN];
        CidGenerator::new(generation).generate(&mut cid);
        dg.extend_from_slice(&cid);
        dg.extend_from_slice(&[0x55; 40]);
        dg
    }

    /// A long-header packet of type `ty` addressed to `dcid`.
    fn long_datagram(version: u32, ty: u8, dcid: &[u8]) -> Vec<u8> {
        let mut dg = vec![0xc0 | (ty << 4)];
        dg.extend_from_slice(&version.to_be_bytes());
        dg.push(dcid.len() as u8);
        dg.extend_from_slice(dcid);
        dg.push(0); // empty SCID
        dg.extend_from_slice(&[0x55; 40]);
        dg
    }

    // -- CIDs and routing ------------------------------------------------

    #[test]
    fn generator_mints_fixed_length_tagged_cids() {
        let g = CidGenerator::new(0xabcd);
        assert_eq!(g.cid_len(), CID_LEN);
        assert_eq!(CID_LEN, 16, "protocol constant: never change");
        let mut a = [0u8; CID_LEN];
        let mut b = [0u8; CID_LEN];
        g.generate(&mut a);
        g.generate(&mut b);
        assert_eq!(&a[..CID_GENERATION_LEN], &[0xab, 0xcd]);
        assert_eq!(cid_generation(&a), Some(0xabcd));
        assert_eq!(cid_generation(&b), Some(0xabcd));
        assert_ne!(
            a[CID_GENERATION_LEN..],
            b[CID_GENERATION_LEN..],
            "random part"
        );
        assert_eq!(g.take_minted(), vec![a, b]);
        assert!(g.take_minted().is_empty());
        assert_eq!(cid_generation(&a[..8]), None, "only CID_LEN CIDs route");
    }

    #[test]
    fn generation_can_avoid_the_previous_process() {
        let cur = process_generation();
        assert_eq!(process_generation(), cur, "stable once picked");
        let next = avoid_generation(cur);
        assert_ne!(next, cur);
        assert_eq!(process_generation(), next);
        assert_eq!(
            avoid_generation(next.wrapping_add(1)),
            next,
            "kept if distinct"
        );
    }

    #[test]
    fn classify_routes_by_generation() {
        let own = 0x1111;
        assert_eq!(classify(&short_datagram(own), own), Class::Own);
        assert_eq!(
            classify(&short_datagram(0x2222), own),
            Class::Foreign(0x2222)
        );
        // A client's first flight addresses a DCID it picked itself.
        for dg in client_flight("localhost") {
            assert_eq!(classify(&dg, own), Class::Initial);
        }
        let mut ours = [0u8; CID_LEN];
        CidGenerator::new(own).generate(&mut ours);
        let mut theirs = [0u8; CID_LEN];
        CidGenerator::new(0x2222).generate(&mut theirs);
        // Handshake packets (v1 type 2, v2 type 3) address our CIDs.
        assert_eq!(classify(&long_datagram(QUIC_V1, 2, &ours), own), Class::Own);
        assert_eq!(
            classify(&long_datagram(QUIC_V2, 3, &theirs), own),
            Class::Foreign(0x2222)
        );
        assert_eq!(
            classify(&long_datagram(QUIC_V1, 2, &[1; 8]), own),
            Class::Unroutable
        );
        // Initial / 0-RTT stay Initial whatever their DCID looks like.
        for (v, ty) in [(QUIC_V1, 0), (QUIC_V1, 1), (QUIC_V2, 1), (QUIC_V2, 2)] {
            assert_eq!(
                classify(&long_datagram(v, ty, &theirs), own),
                Class::Initial
            );
        }
        // Unknown versions go to the engine (version negotiation).
        assert_eq!(
            classify(&long_datagram(0x1a2a_3a4a, 2, &ours), own),
            Class::Initial
        );
        // Server-only packets, empty and truncated datagrams are ignored.
        assert_eq!(classify(&long_datagram(0, 0, &ours), own), Class::Ignore);
        assert_eq!(
            classify(&long_datagram(QUIC_V1, 3, &ours), own),
            Class::Ignore
        );
        assert_eq!(classify(&[], own), Class::Ignore);
        assert_eq!(classify(&[0x40, 1, 2, 3], own), Class::Ignore);
    }

    /// A datagram for another generation reaches the forwarding hook — and
    /// nothing at all is sent back to the client (no stateless reset), with
    /// or without a hook. Injected datagrams are never forwarded again.
    #[test]
    fn foreign_generation_is_forwarded_never_reset() {
        let client = loopback_socket();
        let peer = client.local_addr().unwrap();
        let mut lp = Loop::new(loopback_socket(), session("a"), static_certs(), 0x1111);
        let dg = short_datagram(0x2222);

        // No hook: dropped.
        lp.on_datagram(peer, &dg, false).unwrap();

        let got = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&got);
        lp.forwarder = Some(Forwarder {
            generations: vec![0x2222],
            hook: Arc::new(move |f| sink.lock().unwrap().push(f)),
        });
        lp.on_datagram(peer, &dg, false).unwrap();
        // Another unknown generation is not this hook's business.
        lp.on_datagram(peer, &short_datagram(0x3333), false)
            .unwrap();
        // Forwarded to us already: never bounced back.
        lp.on_datagram(peer, &dg, true).unwrap();

        let got = got.lock().unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].datagram, dg);
        assert_eq!(got[0].peer, peer);
        assert_eq!(got[0].generation, 0x2222);
        assert_eq!(got[0].local, lp.socket.local_addr().ok());
        assert_eq!(lp.table.len(), 0, "no state for foreign connections");

        client
            .set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        let mut buf = [0u8; RECV_BUF];
        assert!(
            client.recv_from(&mut buf).is_err(),
            "nothing (no stateless reset) may be sent back"
        );
    }

    /// Datagrams fed through the control channel are processed as if read
    /// from the socket: the server answers the client from its own socket.
    #[test]
    fn injected_datagrams_are_processed() {
        let client = loopback_socket();
        let peer = client.local_addr().unwrap();
        let mut lp = Loop::new(loopback_socket(), session("a"), static_certs(), 0x1111);
        for dg in client_flight("localhost") {
            lp.command(Command::Inject(Forwarded {
                datagram: dg,
                peer,
                local: None,
                generation: 0x1111,
            }));
        }
        assert_eq!(lp.table.len(), 1, "connection opened");
        let conn = lp.table.conns.values().next().unwrap();
        assert!(
            conn.cids.iter().any(|c| cid_generation(c) == Some(0x1111)),
            "our handshake CID is tracked for routing"
        );
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut buf = [0u8; RECV_BUF];
        let (n, from) = client.recv_from(&mut buf).expect("server handshake reply");
        assert!(n > 0);
        assert_eq!(from, lp.socket.local_addr().unwrap());
    }

    #[test]
    fn blob_framing_round_trips_and_rejects_unknown_versions() {
        let peer: SocketAddr = "[2001:db8::1]:4433".parse().unwrap();
        let parts = BlobParts {
            peer,
            server_name: Some("example.com".into()),
            cids: vec![vec![1; 8], vec![2; CID_LEN]],
            h3: b"h3state",
            quic: b"quicstate",
        };
        let blob = encode_blob(&parts).unwrap();
        let back = decode_blob(blob.as_bytes()).unwrap();
        assert_eq!(back.peer, peer);
        assert_eq!(back.server_name.as_deref(), Some("example.com"));
        assert_eq!(back.cids, parts.cids);
        assert_eq!(back.h3, b"h3state");
        assert_eq!(back.quic, b"quicstate");

        let bytes = blob.as_bytes().to_vec();
        let mut future = bytes.clone();
        future[5] = 2; // format version 2
        let err = decode_blob(&future).err().unwrap().to_string();
        assert!(err.contains("version 2"), "{err}");
        let mut magic = bytes.clone();
        magic[0] = b'X';
        assert!(decode_blob(&magic).is_err());
        let mut cid_len = bytes.clone();
        cid_len[6] = 8;
        assert!(decode_blob(&cid_len).is_err());
        assert!(decode_blob(&bytes[..bytes.len() - 1]).is_err());
        let mut trailing = bytes;
        trailing.push(0);
        assert!(decode_blob(&trailing).is_err());

        let generator = Arc::new(CidGenerator::new(1));
        let dirty = Arc::new(AtomicBool::new(false));
        assert!(import_conn(&future, &generator, &session("b"), None, &dirty).is_err());
    }

    // -- A minimal HTTP/3 client -------------------------------------------

    fn put_varint(out: &mut Vec<u8>, v: u64) {
        if v < 1 << 6 {
            out.push(v as u8);
        } else if v < 1 << 14 {
            out.extend_from_slice(&((v as u16) | 0x4000).to_be_bytes());
        } else {
            out.extend_from_slice(&((v as u32) | 0x8000_0000).to_be_bytes());
        }
    }

    fn get_varint(buf: &[u8], pos: &mut usize) -> u64 {
        let len = 1usize << (buf[*pos] >> 6);
        let mut v = u64::from(buf[*pos] & 0x3f);
        for &b in &buf[*pos + 1..*pos + len] {
            v = (v << 8) | u64::from(b);
        }
        *pos += len;
        v
    }

    struct H3Client {
        sock: UdpSocket,
        server: SocketAddr,
        quic: QuicConnection,
        created: Instant,
        /// DCIDs of the short-header packets sent so far.
        sent_dcids: Vec<Vec<u8>>,
    }

    impl H3Client {
        fn connect(server: SocketAddr) -> H3Client {
            let sock = loopback_socket();
            sock.set_read_timeout(Some(Duration::from_millis(5)))
                .unwrap();
            let mut c = H3Client {
                sock,
                server,
                quic: QuicConnection::client(client_config("localhost"), "localhost").unwrap(),
                created: Instant::now(),
                sent_dcids: Vec::new(),
            };
            c.pump_until(|c| c.quic.is_handshake_complete());
            c
        }

        fn flush(&mut self) {
            loop {
                let dg = self.quic.pop_datagram();
                if dg.is_empty() {
                    break;
                }
                if dg[0] & 0x80 == 0 {
                    self.sent_dcids.push(dg[1..1 + CID_LEN].to_vec());
                }
                self.sock.send_to(&dg, self.server).unwrap();
            }
        }

        /// Exchange datagrams for at most 5 s until `done`.
        fn pump_until(&mut self, mut done: impl FnMut(&mut H3Client) -> bool) {
            let deadline = Instant::now() + Duration::from_secs(5);
            let mut buf = [0u8; RECV_BUF];
            loop {
                self.flush();
                if done(self) {
                    return;
                }
                assert!(Instant::now() < deadline, "client timed out");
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
            self.pump_until(|_| Instant::now() >= until);
        }

        fn get(&mut self, path: &str) -> (u16, String) {
            let id = self.quic.open_bidi().unwrap();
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
            self.quic.write(id, &req).unwrap();
            self.quic.finish(id).unwrap();

            let mut resp = Vec::new();
            self.pump_until(|c| {
                let mut buf = [0u8; 4096];
                loop {
                    match c.quic.read(id, &mut buf) {
                        Ok((0, fin)) => return fin,
                        Ok((n, fin)) => {
                            resp.extend_from_slice(&buf[..n]);
                            if fin {
                                return true;
                            }
                        }
                        Err(_) => return false,
                    }
                }
            });
            parse_response(&resp)
        }
    }

    fn parse_response(buf: &[u8]) -> (u16, String) {
        let mut pos = 0;
        let mut status = 0;
        let mut body = Vec::new();
        while pos < buf.len() {
            let ty = get_varint(buf, &mut pos);
            let len = get_varint(buf, &mut pos) as usize;
            let payload = &buf[pos..pos + len];
            pos += len;
            match ty {
                0x1 => {
                    let fields = QpackDecoder::with_limits(0, 1 << 16)
                        .decode_field_section(payload)
                        .unwrap();
                    let st = fields.iter().find(|f| f.name == b":status").unwrap();
                    status = std::str::from_utf8(&st.value).unwrap().parse().unwrap();
                }
                0x0 => body.extend_from_slice(payload),
                _ => {}
            }
        }
        (status, String::from_utf8(body).unwrap())
    }

    struct Running {
        handle: LoopHandle,
        shutdown: Shutdown,
        thread: JoinHandle<Result<()>>,
    }

    impl Running {
        fn start(socket: UdpSocket, generation: Generation, tag: &'static str) -> Running {
            let (handle, ctl) = control(&socket, generation);
            let shutdown = Shutdown::new();
            let sd = shutdown.clone();
            let thread = std::thread::spawn(move || {
                run_with(socket, session(tag), static_certs(), None, sd, Some(ctl))
            });
            Running {
                handle,
                shutdown,
                thread,
            }
        }

        fn stop(self) {
            self.shutdown.trigger();
            self.thread.join().unwrap().unwrap();
        }
    }

    /// The whole spawn-mode handover on one shared socket: loop A serves a
    /// request; B takes over reading the socket and forwards A's datagrams
    /// to it, so a second request on the same connection is still answered by
    /// A; once quiescent, A exports the connection and B imports it; a third
    /// request on the SAME connection is answered by B.
    #[test]
    fn connection_survives_handover_between_loops() {
        const GEN_A: Generation = 0x0a0a;
        const GEN_B: Generation = 0x0b0b;
        let shared = loopback_socket();
        let server = shared.local_addr().unwrap();
        let a = Running::start(shared.try_clone().unwrap(), GEN_A, "A");

        let mut client = H3Client::connect(server);
        assert_eq!(client.get("/one"), (200, "A:/one".into()));
        assert!(
            !client.sent_dcids.is_empty()
                && client
                    .sent_dcids
                    .iter()
                    .all(|cid| cid_generation(cid) == Some(GEN_A)),
            "the client addresses A's generation-tagged CIDs"
        );

        // Spawn mode: B reads the shared socket, A only sees what B forwards.
        a.handle.stop_reading().unwrap();
        std::thread::sleep(Duration::from_millis(100));
        let b = Running::start(shared.try_clone().unwrap(), GEN_B, "B");
        let forwarded = Arc::new(AtomicUsize::new(0));
        let (to_a, count) = (a.handle.clone(), Arc::clone(&forwarded));
        b.handle
            .set_forwarder(Some(Forwarder {
                generations: vec![GEN_A],
                hook: Arc::new(move |f| {
                    count.fetch_add(1, Ordering::Relaxed);
                    let _ = to_a.inject(f);
                }),
            }))
            .unwrap();
        std::thread::sleep(Duration::from_millis(50));

        assert_eq!(client.get("/two"), (200, "A:/two".into()));
        assert!(forwarded.load(Ordering::Relaxed) > 0, "went through B");

        // Quiescent once every ACK went through: A exports it, B imports it.
        let (sink, blobs) = mpsc::channel();
        a.handle.export_quiescent(sink).unwrap();
        let blob = loop {
            client.settle(Duration::from_millis(50));
            match blobs.recv_timeout(Duration::from_millis(50)) {
                Ok(blob) => break blob,
                Err(RecvTimeoutError::Timeout) => {}
                Err(e) => panic!("{e}"),
            }
        };
        let peer = b
            .handle
            .import(blob)
            .unwrap()
            .recv_timeout(Duration::from_secs(2))
            .unwrap()
            .unwrap();
        assert_eq!(peer, client.sock.local_addr().unwrap());
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(a.handle.connection_count(), 0, "A forgot the connection");
        a.stop();

        assert_eq!(client.get("/three"), (200, "B:/three".into()));
        assert_eq!(b.handle.connection_count(), 1);
        b.stop();
    }

    /// A loop that stopped reading the socket (another process took it over)
    /// reads it again once resumed: new clients are served.
    #[test]
    fn reading_resumes_after_stop() {
        let socket = loopback_socket();
        let server = socket.local_addr().unwrap();
        let a = Running::start(socket, 0x0c0c, "A");
        a.handle.stop_reading().unwrap();
        let wait_reading = |want: bool| {
            let deadline = Instant::now() + Duration::from_secs(2);
            while a.handle.reading.load(Ordering::Acquire) != want {
                assert!(Instant::now() < deadline, "reading never became {want}");
                std::thread::sleep(Duration::from_millis(5));
            }
        };
        wait_reading(false);
        a.handle.resume_reading().unwrap();
        wait_reading(true);
        let mut client = H3Client::connect(server);
        assert_eq!(client.get("/back"), (200, "A:/back".into()));
        a.stop();
    }

    /// `close_all` sends every client an application `CONNECTION_CLOSE`
    /// (`H3_NO_ERROR`), so it gives up at once rather than at its idle
    /// timeout.
    #[test]
    fn close_all_tells_clients() {
        let socket = loopback_socket();
        let server = socket.local_addr().unwrap();
        let a = Running::start(socket, 0x0c0c, "A");
        let mut client = H3Client::connect(server);
        assert_eq!(client.get("/one"), (200, "A:/one".into()));
        a.handle
            .close_all()
            .unwrap()
            .recv_timeout(Duration::from_secs(2))
            .unwrap();
        client.pump_until(|c| c.quic.close_info().is_some());
        let info = client.quic.close_info().unwrap();
        assert_eq!(info.initiator, purecrypto::quic::CloseInitiator::Peer);
        assert_eq!(info.error_code, H3_NO_ERROR);
        a.stop();
    }

    /// A connection still handshaking is not exported.
    #[test]
    fn busy_connections_are_not_exported() {
        let mut lp = Loop::new(loopback_socket(), session("a"), static_certs(), 0x1111);
        let client = loopback_socket();
        let peer = client.local_addr().unwrap();
        for dg in client_flight("localhost") {
            lp.on_datagram(peer, &dg, false).unwrap();
        }
        assert_eq!(lp.table.len(), 1);
        let (sink, blobs) = mpsc::channel();
        lp.command(Command::ExportQuiescent(sink));
        lp.tick();
        assert!(blobs.try_recv().is_err(), "a handshaking connection stays");
        assert_eq!(lp.table.len(), 1);
    }

    #[cfg(feature = "acme")]
    #[test]
    fn acme_waits_for_the_whole_client_hello() {
        let flight = client_flight("h3.example");
        let certs = acme_source();
        let peer: SocketAddr = "127.0.0.1:5555".parse().unwrap();
        assert!(matches!(
            certs.acceptor_for(peer, &[&flight[0]]),
            Choice::NeedMore
        ));
        match certs.acceptor_for(peer, &[&flight[0], &flight[1]]) {
            Choice::Ready(_, sni) => assert_eq!(sni.as_deref(), Some("h3.example")),
            _ => panic!("both datagrams together must select a certificate"),
        }
    }

    /// The whole path: the first datagram is held, the second completes the
    /// ClientHello, and the connection is created from both (the server
    /// answers with its handshake).
    #[cfg(feature = "acme")]
    #[test]
    fn two_datagram_initial_opens_a_connection() {
        let flight = client_flight("localhost");
        let client = loopback_socket();
        let peer = client.local_addr().unwrap();
        let mut lp = Loop::new(loopback_socket(), session("x"), acme_source(), 0x1111);

        lp.on_datagram(peer, &flight[0], false).unwrap();
        assert_eq!(
            lp.table.len(),
            0,
            "no connection before the ClientHello is complete"
        );
        assert_eq!(lp.pending.len(), 1);

        lp.on_datagram(peer, &flight[1], false).unwrap();
        assert!(lp.table.by_addr.contains_key(&peer), "connection created");
        assert!(lp.pending.is_empty());

        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut buf = [0u8; RECV_BUF];
        let (n, from) = client.recv_from(&mut buf).expect("server handshake reply");
        assert!(n > 0);
        assert_eq!(from, lp.socket.local_addr().unwrap());
    }

    #[test]
    fn held_initials_are_capped() {
        let mut pending = HashMap::new();
        for i in 0..(MAX_PENDING_INITIALS + 10) {
            let peer: SocketAddr = format!("10.0.{}.{}:443", i / 256, i % 256).parse().unwrap();
            hold_initial(&mut pending, peer, vec![vec![0u8; 8]]);
        }
        assert_eq!(pending.len(), MAX_PENDING_INITIALS);
    }
}
