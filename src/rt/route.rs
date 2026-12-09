//! Per-connection TLS certificate routing for the ACME path: read the
//! ClientHello off the socket, then pick the certificate (cached/issued cert,
//! the `acme-tls/1` challenge cert, the loopback self-signed, or reject).

use std::io::{ErrorKind, Read};
use std::net::TcpStream;
use std::time::{Duration, Instant};

use crate::acme::{AcmeManager, CertChoice};
use crate::error::Result;
use crate::net::clienthello::{self, ClientHelloInfo};
use crate::rt::common::Port;

/// Cap on bytes buffered while waiting for a complete ClientHello.
const MAX_HELLO: usize = 16 * 1024;

/// Absolute wall-clock deadline for buffering a complete ClientHello.
///
/// The per-read inactivity timeout cannot stop a slow-trickle slowloris that
/// dribbles a byte at a time (each read resets the timer), so the TLS-routing
/// handshake phase gets a hard ceiling: a real client's ClientHello arrives in
/// the first packet, well under a second, so a few seconds is comfortably
/// generous while still bounding an attacker. Once it elapses we give up on the
/// connection (`Ok(None)`), releasing the worker.
const HELLO_DEADLINE: Duration = Duration::from_secs(10);

/// While a handover port is attached, reads wake up this often to check
/// whether an exec handover's deadline has passed (as the serve loop's idle
/// ticks do).
const HANDOFF_TICK: Duration = Duration::from_millis(100);

/// Read from `stream` until a full ClientHello is buffered. Returns the consumed
/// bytes (to be replayed into the TLS engine) and the parsed info, or `None` if
/// the peer closed / sent too much non-TLS data / missed the [`HELLO_DEADLINE`].
///
/// With a handover `port`, the wait also gives up (`None`) once an exec
/// handover is past its migration deadline, so a silent client cannot hold
/// the exec back. Such a connection has no TLS state yet, which a handed-over
/// connection cannot represent, so it is never moved: until the deadline it
/// may still send its ClientHello and be served (then handed over at its next
/// idle point), and in spawn mode this process simply finishes it.
///
/// While reading, the socket's read timeout is clamped to the time left before
/// the deadline so a blocking read can never overshoot it. The caller is
/// responsible for restoring the normal I/O timeout afterwards (see
/// `apply_timeouts`).
pub(crate) fn read_client_hello(
    stream: &mut TcpStream,
    port: Option<&Port>,
) -> Result<Option<(Vec<u8>, ClientHelloInfo)>> {
    let mut buf: Vec<u8> = Vec::with_capacity(1024);
    let mut tmp = [0u8; 4096];
    let deadline = Instant::now() + HELLO_DEADLINE;
    loop {
        if let Some(info) = clienthello::peek(&buf)? {
            return Ok(Some((buf, info)));
        }
        if buf.len() > MAX_HELLO || must_close(port) {
            return Ok(None);
        }
        // Bound the next read by the time remaining before the deadline (and,
        // with a port, by the handover tick).
        let mut remaining = match deadline.checked_duration_since(Instant::now()) {
            Some(d) if !d.is_zero() => d,
            _ => return Ok(None), // handshake-phase deadline exceeded
        };
        if port.is_some() {
            remaining = remaining.min(HANDOFF_TICK);
        }
        stream.set_read_timeout(Some(remaining)).ok();
        let n = match stream.read(&mut tmp) {
            Ok(n) => n,
            // A handover tick: loop to re-check the upgrade and the deadline.
            Err(e)
                if port.is_some()
                    && matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) =>
            {
                continue;
            }
            // A timed-out read means the peer went idle or hit the deadline.
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                return Ok(None);
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        };
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

/// Whether an exec handover's deadline has passed: a connection still
/// waiting for its ClientHello must close now.
#[cfg(all(unix, feature = "upgrade"))]
fn must_close(port: Option<&Port>) -> bool {
    port.is_some_and(|p| p.status() == crate::upgrade::Migration::Close)
}

#[cfg(not(all(unix, feature = "upgrade")))]
fn must_close(port: Option<&Port>) -> bool {
    port.is_some_and(|p| match *p {})
}

/// Choose the certificate for a peeked ClientHello.
pub(crate) fn choose(mgr: &AcmeManager, info: &ClientHelloInfo, loopback: bool) -> CertChoice {
    // A TLS-ALPN-01 validation connection must get the challenge cert (and only
    // when one is actually pending for that host).
    if info.wants_acme_tls() {
        return match info
            .server_name
            .as_deref()
            .and_then(|h| mgr.challenge_acceptor(h))
        {
            Some(acceptor) => CertChoice::Serve(acceptor),
            None => CertChoice::Reject,
        };
    }
    mgr.choose(info.server_name.as_deref(), loopback)
}
