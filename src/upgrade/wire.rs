//! The handover wire format: a stream of length-prefixed frames, each optionally
//! carrying file descriptors.
//!
//! ```text
//! frame = length u32 ‖ kind u8 ‖ nfds u8 ‖ fd i32 × nfds ‖ payload
//! ```
//!
//! All integers are big-endian; `length` counts everything after itself. Over
//! a Unix socket the descriptors travel as `SCM_RIGHTS` ancillary data attached
//! to the frame's bytes and the `fd` slots hold `-1`; in a state file (exec
//! mode) the descriptors are inherited across `exec` and the slots hold their
//! numbers. Either way a frame's descriptors belong to that frame, in order.
//!
//! The old and new process usually run different httpsd versions, so the format
//! is built to evolve: the first frame is a [`HELLO`](kind::HELLO) carrying a
//! protocol version, and a receiver skips (closing its descriptors) any frame
//! kind it does not know.

use std::net::SocketAddr;

use crate::error::{Error, Result};

/// Leading magic of the `HELLO` payload.
pub(crate) const MAGIC: &[u8; 8] = b"HTTPSDUP";
/// The protocol version this build writes. A receiver accepts any version with
/// the same major (high byte); minor bumps only add frame kinds or trailing
/// payload fields, which older receivers ignore.
///
/// * `0x0100` — listeners only.
/// * `0x0101` — adds [`CONN`](kind::CONN) frames (live connections) and the
///   `READY` payload (the new process's `HELLO`, so the old one knows it may
///   send connections).
/// * `0x0102` — adds the `HELLO` feature flags ([`FEATURE_QUIC`]) and the
///   HTTP/3 frames: [`QUIC_GENERATION`](kind::QUIC_GENERATION),
///   [`QUIC_DGRAM`](kind::QUIC_DGRAM) and [`QUIC_CONN`](kind::QUIC_CONN).
/// * `0x0103` — adds [`ABORT`](kind::ABORT) (spawn mode: the new process
///   gives up during the old one's probation).
pub(crate) const PROTO_VERSION: u16 = 0x0103;
/// The first protocol version whose receivers take [`CONN`](kind::CONN) frames.
pub(crate) const PROTO_CONNS: u16 = 0x0101;
/// `HELLO` feature flag: the sender moves HTTP/3 (QUIC) connections — as the
/// new process (in `READY`), it forwards the old process's datagrams and
/// imports its connections; as the old one, it sends its generation. Only
/// set by builds with HTTP/3.
pub(crate) const FEATURE_QUIC: u32 = 1;
/// `HELLO` feature flag: the sender imports HTTP/2 connections (`CONN`
/// frames whose session state has engine 2). Builds announcing 0x0101 may
/// or may not: without this flag, HTTP/2 connections are not sent.
pub(crate) const FEATURE_H2: u32 = 2;
/// Upper bound on a frame's size, so a corrupt length can't trigger a huge
/// allocation.
pub(crate) const MAX_FRAME: usize = 16 << 20;
/// Upper bound on the descriptors a single frame may carry.
pub(crate) const MAX_FDS: usize = 16;

/// Frame kinds.
pub(crate) mod kind {
    /// old → new, first frame: magic, protocol version, sender's httpsd version.
    pub(crate) const HELLO: u8 = 1;
    /// old → new: one listening socket (1 fd): role and local address.
    pub(crate) const LISTENER: u8 = 2;
    /// old → new: all listeners have been sent.
    pub(crate) const LISTENERS_END: u8 = 3;
    /// new → old: the new process is serving; the old one may stop accepting.
    /// Since 0x0101 the payload is the new process's `HELLO` payload (empty
    /// from older senders).
    pub(crate) const READY: u8 = 4;
    /// old → new: the handover is complete; nothing more follows.
    pub(crate) const DONE: u8 = 5;
    /// old → new (since 0x0101): one live connection (1 fd), at a quiescent
    /// point: the listener it was accepted on and its session state (see
    /// [`parse_conn`](super::parse_conn)). A receiver that skips it closes the socket,
    /// which is the safe fallback: the client sees an idle connection close.
    pub(crate) const CONN: u8 = 6;
    /// old → new (since 0x0102), before `LISTENERS_END`: the connection-ID
    /// generation (`u16`) of the old process's HTTP/3 loops, which the new
    /// process must not reuse; datagrams addressed to it belong to the old
    /// process.
    pub(crate) const QUIC_GENERATION: u8 = 7;
    /// new → old (since 0x0102, spawn mode, after `READY`): a datagram the
    /// new process read on a shared HTTP/3 socket for one of the old
    /// process's connections (see [`quic_dgram`](super::quic_dgram)).
    #[cfg_attr(not(feature = "h3"), allow(dead_code))]
    pub(crate) const QUIC_DGRAM: u8 = 8;
    /// old → new (since 0x0102): one exported HTTP/3 connection, no
    /// descriptor (the UDP socket is the listener's). Same payload layout as
    /// [`CONN`]: role (`Quic`), listener address, the connection's state.
    /// It carries traffic secrets. A receiver that skips it loses the
    /// connection (the client times out and reconnects).
    pub(crate) const QUIC_CONN: u8 = 9;
    /// new → old (since 0x0103, spawn mode): the new process cannot take
    /// over after all; the payload is a UTF-8 reason. Before `READY`, or
    /// during the old process's probation after it, the old process resumes
    /// serving and stops the new one; later it is ignored. An old process
    /// that does not know it skips it.
    pub(crate) const ABORT: u8 = 10;
}

/// A byte buffer that may hold connection secrets (an exported TLS state):
/// wiped on drop. Size it up front (`with_capacity`) where possible, since a
/// reallocation leaves an unwiped copy behind.
#[derive(Default)]
pub(crate) struct SecretBuf(Vec<u8>);

impl SecretBuf {
    pub(crate) fn with_capacity(n: usize) -> SecretBuf {
        SecretBuf(Vec::with_capacity(n))
    }
}

impl std::ops::Deref for SecretBuf {
    type Target = Vec<u8>;
    fn deref(&self) -> &Vec<u8> {
        &self.0
    }
}

impl std::ops::DerefMut for SecretBuf {
    fn deref_mut(&mut self) -> &mut Vec<u8> {
        &mut self.0
    }
}

impl Drop for SecretBuf {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

impl std::fmt::Debug for SecretBuf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SecretBuf([REDACTED; {} bytes])", self.0.len())
    }
}

/// Zero a buffer's whole capacity and empty it. Secrets only exist with TLS
/// compiled in; without it this just clears.
pub(crate) fn wipe(v: &mut Vec<u8>) {
    #[cfg(feature = "tls")]
    purecrypto::zeroize::Zeroize::zeroize(v);
    #[cfg(not(feature = "tls"))]
    v.clear();
}

/// What a listening socket is used for, so the new process can match it to the
/// server that wants it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Role {
    /// A server's main TCP listener (HTTP or HTTPS).
    Tcp = 1,
    /// The plain-HTTP redirect / ACME HTTP-01 listener.
    Redirect = 2,
    /// The HTTP/3 UDP socket.
    Quic = 3,
}

impl Role {
    fn from_u8(v: u8) -> Option<Role> {
        match v {
            1 => Some(Role::Tcp),
            2 => Some(Role::Redirect),
            3 => Some(Role::Quic),
            _ => None,
        }
    }

    /// Whether the role's socket is a stream (TCP) socket rather than datagram.
    pub(crate) fn is_stream(self) -> bool {
        !matches!(self, Role::Quic)
    }
}

/// A decoded frame. `fds` holds the raw numbers from the frame (meaningful only
/// in a state file; `-1` over a socket). The payload may hold secrets (a
/// `CONN` frame's TLS state) and is wiped on drop.
#[derive(Debug)]
pub(crate) struct Frame {
    pub(crate) kind: u8,
    pub(crate) fds: Vec<i32>,
    pub(crate) payload: SecretBuf,
}

/// Serialize one frame.
pub(crate) fn encode_frame(kind: u8, fds: &[i32], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + 2 + 4 * fds.len() + payload.len());
    put_frame(&mut out, kind, fds, payload);
    out
}

/// Append one serialized frame to `out`.
pub(crate) fn put_frame(out: &mut Vec<u8>, kind: u8, fds: &[i32], payload: &[u8]) {
    assert!(fds.len() <= MAX_FDS);
    let body_len = 2 + 4 * fds.len() + payload.len();
    out.extend_from_slice(&(body_len as u32).to_be_bytes());
    out.push(kind);
    out.push(fds.len() as u8);
    for fd in fds {
        out.extend_from_slice(&fd.to_be_bytes());
    }
    out.extend_from_slice(payload);
}

/// A `CONN` frame, serialized into a wiped-on-drop buffer: it carries the
/// connection's TLS state.
pub(crate) fn encode_conn_frame(fd: i32, role: Role, addr: SocketAddr, state: &[u8]) -> SecretBuf {
    encode_state_frame(kind::CONN, &[fd], role, addr, state)
}

/// A `QUIC_CONN` frame (no descriptor), serialized into a wiped-on-drop
/// buffer: it carries the connection's traffic secrets.
pub(crate) fn encode_quic_conn_frame(addr: SocketAddr, state: &[u8]) -> SecretBuf {
    encode_state_frame(kind::QUIC_CONN, &[], Role::Quic, addr, state)
}

/// A frame with a `CONN`-layout payload (see [`parse_conn`]).
fn encode_state_frame(
    kind: u8,
    fds: &[i32],
    role: Role,
    addr: SocketAddr,
    state: &[u8],
) -> SecretBuf {
    // Same leading fields as a `LISTENER` payload.
    let head = listener(role, addr);
    let payload_len = head.len() + 4 + state.len();
    let body_len = 2 + 4 * fds.len() + payload_len;
    let mut out = SecretBuf::with_capacity(4 + body_len);
    out.extend_from_slice(&(body_len as u32).to_be_bytes());
    out.push(kind);
    out.push(fds.len() as u8);
    for fd in fds {
        out.extend_from_slice(&fd.to_be_bytes());
    }
    out.extend_from_slice(&head);
    out.extend_from_slice(&(state.len() as u32).to_be_bytes());
    out.extend_from_slice(state);
    out
}

/// Parse a `CONN` (or `QUIC_CONN`) payload: role, the address of the listener the connection
/// was accepted on, and its session state (opaque here; see
/// `Session::export_state`). `Ok(None)` for a role this build doesn't know.
///
/// ```text
/// role u8 ‖ listener address str ‖ state-length u32 ‖ state
/// ```
pub(crate) fn parse_conn(p: &[u8]) -> Result<Option<(Role, SocketAddr, &[u8])>> {
    let mut c = Cursor(p);
    let role = c.u8()?;
    let addr = c.str()?.parse().map_err(|_| bad("bad listener address"))?;
    let state = c.bytes()?;
    Ok(Role::from_u8(role).map(|r| (r, addr, state)))
}

/// Incremental frame parser over a byte stream. Its buffer may hold `CONN`
/// frames' secrets, so it is wiped as frames are consumed and on drop.
#[derive(Default)]
pub(crate) struct FrameReader {
    buf: Vec<u8>,
}

impl Drop for FrameReader {
    fn drop(&mut self) {
        wipe(&mut self.buf);
    }
}

impl FrameReader {
    /// Append received bytes.
    pub(crate) fn feed(&mut self, data: &[u8]) {
        if self.buf.len() + data.len() > self.buf.capacity() {
            // Grow by hand so the old allocation is wiped, not just freed.
            let mut bigger = Vec::with_capacity((self.buf.len() + data.len()).max(8 * 1024) * 2);
            bigger.extend_from_slice(&self.buf);
            wipe(&mut self.buf);
            self.buf = bigger;
        }
        self.buf.extend_from_slice(data);
    }

    /// Whether a partial frame is buffered.
    pub(crate) fn has_partial(&self) -> bool {
        !self.buf.is_empty()
    }

    /// Pop the next complete frame, if one is buffered.
    pub(crate) fn next_frame(&mut self) -> Result<Option<Frame>> {
        if self.buf.len() < 4 {
            return Ok(None);
        }
        let len = u32::from_be_bytes(self.buf[..4].try_into().unwrap()) as usize;
        if !(2..=MAX_FRAME).contains(&len) {
            return Err(bad("frame length out of range"));
        }
        if self.buf.len() < 4 + len {
            return Ok(None);
        }
        let body = &self.buf[4..4 + len];
        let kind = body[0];
        let nfds = body[1] as usize;
        if nfds > MAX_FDS || 2 + 4 * nfds > len {
            return Err(bad("frame descriptor count out of range"));
        }
        let fds = (0..nfds)
            .map(|i| i32::from_be_bytes(body[2 + 4 * i..6 + 4 * i].try_into().unwrap()))
            .collect();
        let src = &body[2 + 4 * nfds..];
        let mut payload = SecretBuf::with_capacity(src.len());
        payload.extend_from_slice(src);
        // Shift the rest down, then zero the vacated tail.
        let rest = self.buf.len() - (4 + len);
        self.buf.copy_within(4 + len.., 0);
        self.buf[rest..].fill(0);
        self.buf.truncate(rest);
        Ok(Some(Frame { kind, fds, payload }))
    }
}

/// The `HELLO` feature flags of this build.
pub(crate) const fn features() -> u32 {
    let quic = if cfg!(feature = "h3") {
        FEATURE_QUIC
    } else {
        0
    };
    let h2 = if cfg!(feature = "h2") { FEATURE_H2 } else { 0 };
    quic | h2
}

/// `HELLO` payload: magic, protocol version, sender's httpsd version, and
/// (since 0x0102) its feature flags.
pub(crate) fn hello() -> Vec<u8> {
    let mut p = MAGIC.to_vec();
    p.extend_from_slice(&PROTO_VERSION.to_be_bytes());
    put_str(&mut p, env!("CARGO_PKG_VERSION"));
    p.extend_from_slice(&features().to_be_bytes());
    p
}

/// A parsed `HELLO` payload.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Hello {
    pub(crate) proto: u16,
    pub(crate) version: String,
    /// Feature flags (`0` from senders older than 0x0102).
    pub(crate) features: u32,
}

/// Parse a `HELLO` payload. Fails if the magic is wrong or the protocol
/// major differs from ours.
pub(crate) fn parse_hello(p: &[u8]) -> Result<Hello> {
    let mut c = Cursor(p);
    if c.take(MAGIC.len())? != MAGIC {
        return Err(bad("not an httpsd handover stream"));
    }
    let proto = c.u16()?;
    if proto >> 8 != PROTO_VERSION >> 8 {
        return Err(bad("incompatible handover protocol version"));
    }
    let version = c.str()?;
    let features = if c.0.len() >= 4 { c.u32()? } else { 0 };
    Ok(Hello {
        proto,
        version,
        features,
    })
}

/// `QUIC_GENERATION` payload.
pub(crate) fn quic_generation(generation: u16) -> [u8; 2] {
    generation.to_be_bytes()
}

/// Parse a `QUIC_GENERATION` payload.
pub(crate) fn parse_quic_generation(p: &[u8]) -> Result<u16> {
    Cursor(p).u16()
}

/// A `QUIC_DGRAM` frame:
///
/// ```text
/// listener address str ‖ peer address str ‖ datagram (rest of the payload)
/// ```
#[cfg_attr(not(feature = "h3"), allow(dead_code))]
pub(crate) fn quic_dgram(listener: SocketAddr, peer: SocketAddr, datagram: &[u8]) -> Vec<u8> {
    let mut p = Vec::with_capacity(64 + datagram.len());
    put_str(&mut p, &listener.to_string());
    put_str(&mut p, &peer.to_string());
    p.extend_from_slice(datagram);
    encode_frame(kind::QUIC_DGRAM, &[], &p)
}

/// Parse a `QUIC_DGRAM` payload: listener address, peer address, datagram.
#[cfg_attr(not(feature = "h3"), allow(dead_code))]
pub(crate) fn parse_quic_dgram(p: &[u8]) -> Result<(SocketAddr, SocketAddr, &[u8])> {
    let mut c = Cursor(p);
    let listener = c.str()?.parse().map_err(|_| bad("bad listener address"))?;
    let peer = c.str()?.parse().map_err(|_| bad("bad peer address"))?;
    Ok((listener, peer, c.0))
}

/// `LISTENER` payload: role and local address.
pub(crate) fn listener(role: Role, addr: SocketAddr) -> Vec<u8> {
    let mut p = vec![role as u8];
    put_str(&mut p, &addr.to_string());
    p
}

/// Parse a `LISTENER` payload. `Ok(None)` for a role this build doesn't know.
pub(crate) fn parse_listener(p: &[u8]) -> Result<Option<(Role, SocketAddr)>> {
    let mut c = Cursor(p);
    let role = c.u8()?;
    let addr = c.str()?.parse().map_err(|_| bad("bad listener address"))?;
    Ok(Role::from_u8(role).map(|r| (r, addr)))
}

fn put_str(out: &mut Vec<u8>, s: &str) {
    let b = &s.as_bytes()[..s.len().min(u16::MAX as usize)];
    out.extend_from_slice(&(b.len() as u16).to_be_bytes());
    out.extend_from_slice(b);
}

/// Bounds-checked reader over a payload. Trailing bytes are ignored on purpose:
/// newer senders may append fields.
pub(crate) struct Cursor<'a>(pub(crate) &'a [u8]);

impl<'a> Cursor<'a> {
    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.0.len() < n {
            return Err(bad("truncated handover frame"));
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }
    pub(crate) fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    pub(crate) fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().unwrap()))
    }
    pub(crate) fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }
    /// A `u32`-length-prefixed byte string.
    pub(crate) fn bytes(&mut self) -> Result<&'a [u8]> {
        let n = self.u32()? as usize;
        self.take(n)
    }
    fn str(&mut self) -> Result<String> {
        let n = self.u16()? as usize;
        String::from_utf8(self.take(n)?.to_vec()).map_err(|_| bad("bad string in handover frame"))
    }
}

pub(crate) fn bad(why: &str) -> Error {
    Error::Upgrade(why.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_roundtrip_across_arbitrary_splits() {
        let mut stream = encode_frame(kind::HELLO, &[], &hello());
        stream.extend(encode_frame(
            kind::LISTENER,
            &[7],
            &listener(Role::Quic, "[::1]:443".parse().unwrap()),
        ));
        stream.extend(encode_frame(kind::DONE, &[], &[]));
        for split in 0..stream.len() {
            let mut r = FrameReader::default();
            let mut frames = Vec::new();
            r.feed(&stream[..split]);
            while let Some(f) = r.next_frame().unwrap() {
                frames.push(f);
            }
            r.feed(&stream[split..]);
            while let Some(f) = r.next_frame().unwrap() {
                frames.push(f);
            }
            assert!(!r.has_partial());
            assert_eq!(frames.len(), 3, "split at {split}");
            assert_eq!(frames[0].kind, kind::HELLO);
            let h = parse_hello(&frames[0].payload).unwrap();
            assert_eq!(h.proto, PROTO_VERSION);
            assert_eq!(h.version, env!("CARGO_PKG_VERSION"));
            assert_eq!(h.features, features());
            assert_eq!(frames[1].fds, vec![7]);
            assert_eq!(
                parse_listener(&frames[1].payload).unwrap(),
                Some((Role::Quic, "[::1]:443".parse().unwrap()))
            );
            assert_eq!(frames[2].kind, kind::DONE);
        }
    }

    #[test]
    fn rejects_bad_lengths_and_fd_counts() {
        let mut r = FrameReader::default();
        r.feed(&(u32::MAX).to_be_bytes());
        assert!(r.next_frame().is_err());

        let mut r = FrameReader::default();
        r.feed(&[0, 0, 0, 2, kind::DONE, 3]); // claims 3 fds in a 2-byte body
        assert!(r.next_frame().is_err());
    }

    #[test]
    fn hello_checks_magic_and_major() {
        assert!(parse_hello(b"NOTMAGIC\x01\x00\x00\x00").is_err());
        let mut p = MAGIC.to_vec();
        p.extend_from_slice(&0x0200u16.to_be_bytes());
        p.extend_from_slice(&[0, 0]);
        assert!(parse_hello(&p).is_err());
        // Same major, newer minor, extra trailing field: accepted.
        let mut p = MAGIC.to_vec();
        p.extend_from_slice(&0x01ffu16.to_be_bytes());
        p.extend_from_slice(&[0, 1, b'9', 0, 0, 0, 3, 0xAA, 0xBB]);
        let h = parse_hello(&p).unwrap();
        assert_eq!((h.proto, h.version.as_str(), h.features), (0x01ff, "9", 3));
        // An 0x0101 sender has no feature flags.
        let mut p = MAGIC.to_vec();
        p.extend_from_slice(&0x0101u16.to_be_bytes());
        p.extend_from_slice(&[0, 1, b'8']);
        assert_eq!(parse_hello(&p).unwrap().features, 0);
    }

    #[test]
    fn quic_frames_roundtrip() {
        let l: SocketAddr = "[::]:443".parse().unwrap();
        let peer: SocketAddr = "192.0.2.7:50000".parse().unwrap();
        let mut r = FrameReader::default();
        r.feed(&quic_dgram(l, peer, b"\x40datagram"));
        r.feed(&encode_quic_conn_frame(l, b"blob"));
        r.feed(&encode_frame(
            kind::QUIC_GENERATION,
            &[],
            &quic_generation(0xbeef),
        ));
        let f = r.next_frame().unwrap().unwrap();
        assert_eq!(f.kind, kind::QUIC_DGRAM);
        assert_eq!(
            parse_quic_dgram(&f.payload).unwrap(),
            (l, peer, &b"\x40datagram"[..])
        );
        let f = r.next_frame().unwrap().unwrap();
        assert_eq!((f.kind, f.fds.len()), (kind::QUIC_CONN, 0));
        assert_eq!(
            parse_conn(&f.payload).unwrap(),
            Some((Role::Quic, l, &b"blob"[..]))
        );
        let f = r.next_frame().unwrap().unwrap();
        assert_eq!(parse_quic_generation(&f.payload).unwrap(), 0xbeef);
        assert!(parse_quic_dgram(b"\x00").is_err());
    }

    #[test]
    fn conn_frames_roundtrip_and_interleave() {
        let addr: SocketAddr = "127.0.0.1:8443".parse().unwrap();
        let state = b"\x01\x01\x00session-state".to_vec();
        let mut stream = encode_frame(kind::HELLO, &[], &hello());
        stream.extend_from_slice(&encode_conn_frame(42, Role::Tcp, addr, &state));
        stream.extend(encode_frame(kind::DONE, &[], &[]));
        for split in 0..stream.len() {
            let mut r = FrameReader::default();
            let mut frames = Vec::new();
            for part in [&stream[..split], &stream[split..]] {
                r.feed(part);
                while let Some(f) = r.next_frame().unwrap() {
                    frames.push(f);
                }
            }
            assert!(!r.has_partial());
            assert_eq!(frames.len(), 3, "split at {split}");
            assert_eq!(frames[1].kind, kind::CONN);
            assert_eq!(frames[1].fds, vec![42]);
            let (role, a, s) = parse_conn(&frames[1].payload).unwrap().unwrap();
            assert_eq!((role, a, s), (Role::Tcp, addr, &state[..]));
            assert_eq!(frames[2].kind, kind::DONE);
        }
    }

    #[test]
    fn conn_payload_is_bounds_checked_and_extensible() {
        let addr: SocketAddr = "[::1]:80".parse().unwrap();
        let frame = encode_conn_frame(-1, Role::Redirect, addr, b"abc");
        let payload = &frame[10..]; // length, kind, nfds, one fd slot
        // Truncated anywhere: an error, never a panic.
        for cut in 0..payload.len() {
            assert!(parse_conn(&payload[..cut]).is_err(), "cut at {cut}");
        }
        // A newer sender's trailing fields are ignored.
        let mut longer = payload.to_vec();
        longer.extend_from_slice(b"future");
        assert_eq!(
            parse_conn(&longer).unwrap(),
            Some((Role::Redirect, addr, &b"abc"[..]))
        );
        // An unknown role is skipped, not an error.
        let mut unknown = payload.to_vec();
        unknown[0] = 99;
        assert_eq!(parse_conn(&unknown).unwrap(), None);
    }

    #[test]
    fn unknown_listener_role_is_skipped_not_an_error() {
        let mut p = vec![99];
        put_str(&mut p, "127.0.0.1:80");
        assert_eq!(parse_listener(&p).unwrap(), None);
    }
}
