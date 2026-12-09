//! The sans-I/O HTTP/1.x connection engine.
//!
//! [`H1Conn`] owns no socket. You [`feed`](H1Conn::feed) it the plaintext bytes
//! that arrived on the connection, [`poll_request`](H1Conn::poll_request) until
//! it yields a complete [`Request`], hand it back a [`Response`] with
//! [`respond`](H1Conn::respond), and drain the serialized reply with
//! [`take_out`](H1Conn::take_out). A runtime driver supplies the actual I/O (and,
//! for HTTPS, a TLS layer sits between the socket and this engine).

use std::fs::File;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use super::response::BodyKind;
use super::response::STREAM_CHUNK;
use super::stream::{StreamPoll, StreamReceiver};
use super::{Headers, Method, Request, Response, StatusCode, Version};
use crate::error::{Error, Result};
use crate::proto::read_at_exact;

/// Tunable limits applied while parsing requests, to bound memory use and
/// reject abusive peers.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Maximum size of the request line + header block, in bytes.
    pub max_header_bytes: usize,
    /// Maximum size of a (buffered) request body, in bytes.
    pub max_body_bytes: usize,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            max_header_bytes: 64 * 1024,
            max_body_bytes: 16 * 1024 * 1024,
        }
    }
}

/// Per-request facts the engine must remember between [`H1Conn::poll_request`]
/// and [`H1Conn::respond`].
#[derive(Debug, Clone, Copy)]
struct Pending {
    version: Version,
    keep_alive: bool,
    is_head: bool,
}

/// A response body being sent across multiple drains.
#[derive(Debug)]
enum OutStream {
    /// A file region.
    File {
        file: Arc<File>,
        /// Absolute offset of the next byte to read.
        offset: u64,
        /// Bytes still to send.
        remaining: u64,
    },
    /// A producer-fed stream, framed as HTTP/1.1 chunks or (on HTTP/1.0) sent
    /// raw and delimited by closing the connection.
    Channel {
        rx: Arc<StreamReceiver>,
        chunked: bool,
    },
}

/// A sans-I/O HTTP/1.x server connection.
#[derive(Debug)]
pub struct H1Conn {
    inbuf: Vec<u8>,
    outbuf: Vec<u8>,
    /// A file or stream body still being sent. While set,
    /// [`take_out`](H1Conn::take_out) keeps yielding the next piece until it
    /// ends, and no further request is parsed (responses must not interleave).
    body_stream: Option<OutStream>,
    limits: Limits,
    /// The request currently awaiting a response, if any. While set,
    /// `poll_request` yields nothing (one in-flight request at a time).
    pending: Option<Pending>,
    /// How far into `inbuf` we have already scanned for the header-terminating
    /// `\r\n\r\n`. Lets a request fed one byte at a time resume the scan instead
    /// of re-scanning the whole buffer every poll (otherwise O(n²)). Indexes
    /// into `inbuf`, so it MUST be reset to 0 whenever consumed bytes are
    /// drained from `inbuf`.
    head_scanned: usize,
    /// In-progress chunked-body decode state, persisted across polls so a slowly
    /// arriving body is decoded incrementally rather than from offset 0 each
    /// time (otherwise O(n²)). Present only while a chunked body is mid-receive.
    chunk: Option<ChunkDecoder>,
    /// Set once a response with `Connection: close` (or a fatal error) has been
    /// serialized; the driver should close after draining `outbuf`.
    closed: bool,
    /// Whether a `100 Continue` interim response has already been emitted for
    /// the request currently being received.
    interim_sent: bool,
    /// Optional `Server` header value advertised on responses.
    server_name: Option<String>,
    /// Lenient (compatibility) parsing: accept bare-LF line endings and
    /// colon-less header lines, and keep the raw head on each request. See
    /// [`set_lenient`](H1Conn::set_lenient).
    lenient: bool,
}

impl Default for H1Conn {
    fn default() -> H1Conn {
        H1Conn::new(Limits::default())
    }
}

impl H1Conn {
    /// Create a new connection engine with the given limits.
    pub fn new(limits: Limits) -> H1Conn {
        H1Conn {
            inbuf: Vec::new(),
            outbuf: Vec::new(),
            body_stream: None,
            limits,
            pending: None,
            head_scanned: 0,
            chunk: None,
            closed: false,
            interim_sent: false,
            server_name: Some(concat!("httpsd/", env!("CARGO_PKG_VERSION")).to_owned()),
            lenient: false,
        }
    }

    /// Set the `Server` header value (or `None` to omit it).
    pub fn set_server_name(&mut self, name: Option<String>) {
        self.server_name = name;
    }

    /// Enable lenient request parsing, for compatibility with clients (and test
    /// suites) that send not-quite-conforming HTTP/1 — e.g. to emulate PHP's
    /// built-in server. Off by default. When on:
    ///
    /// - lines may end in a bare LF instead of CRLF (including the blank line
    ///   that ends the head);
    /// - a header line without a colon is kept rather than rejected, as a field
    ///   with that line as its name and an empty value;
    /// - each request carries its head exactly as received, via
    ///   [`Request::raw_head`].
    ///
    /// Everything else stays strict: bare CR, control characters, obsolete
    /// line folding, and ambiguous body framing are still refused.
    ///
    /// **Do not enable this behind a proxy or load balancer**: accepting line
    /// endings the front end parses differently is the classic recipe for
    /// request smuggling.
    pub fn set_lenient(&mut self, on: bool) {
        self.lenient = on;
    }

    /// Push freshly received plaintext bytes into the engine.
    pub fn feed(&mut self, data: &[u8]) {
        self.inbuf.extend_from_slice(data);
    }

    /// Drain and return the next batch of serialized response bytes.
    ///
    /// The caller is expected to write the returned bytes to the transport in
    /// full, then keep calling while [`has_output`](Self::has_output) is true so
    /// a file body is streamed to completion. Returns queued buffer bytes first;
    /// once those are drained it reads and returns the next `STREAM_CHUNK` of
    /// any in-progress file body. Returns an empty vec when there is nothing
    /// pending. A mid-stream read error (or a file that shrank) drops the stream
    /// and marks the connection for close rather than panicking.
    ///
    /// For a stream body ([`Body::channel`](super::Body::channel)) an empty
    /// vec may also mean "nothing produced yet" while
    /// [`is_streaming`](Self::is_streaming) is true: call again once the
    /// stream's producer has written more.
    pub fn take_out(&mut self) -> Vec<u8> {
        if !self.outbuf.is_empty() {
            return std::mem::take(&mut self.outbuf);
        }
        match self.body_stream.as_mut() {
            None => Vec::new(),
            Some(OutStream::File {
                file,
                offset,
                remaining,
            }) => {
                let want = (*remaining as usize).min(STREAM_CHUNK);
                let mut buf = vec![0u8; want];
                match read_at_exact(file, *offset, &mut buf) {
                    Ok(n) => {
                        buf.truncate(n);
                        *offset += n as u64;
                        *remaining -= n as u64;
                        if n < want {
                            // The file came up short of the promised
                            // Content-Length: the response is now corrupt, so
                            // close the connection.
                            self.body_stream = None;
                            self.closed = true;
                        } else if *remaining == 0 {
                            self.body_stream = None;
                        }
                        buf
                    }
                    Err(_) => {
                        self.body_stream = None;
                        self.closed = true;
                        Vec::new()
                    }
                }
            }
            Some(OutStream::Channel { rx, chunked }) => {
                let chunked = *chunked;
                match rx.poll(STREAM_CHUNK) {
                    StreamPoll::Data(data) if chunked => {
                        let mut out = Vec::with_capacity(data.len() + 12);
                        out.extend_from_slice(format!("{:x}\r\n", data.len()).as_bytes());
                        out.extend_from_slice(&data);
                        out.extend_from_slice(b"\r\n");
                        out
                    }
                    StreamPoll::Data(data) => data,
                    StreamPoll::Pending => Vec::new(),
                    StreamPoll::End => {
                        self.body_stream = None;
                        if chunked {
                            b"0\r\n\r\n".to_vec()
                        } else {
                            // HTTP/1.0: the body ends where the connection does
                            // (`closed` was set when the head was serialized).
                            Vec::new()
                        }
                    }
                    StreamPoll::Aborted => {
                        // Leave the chunked body unterminated and close, so the
                        // client can tell the response is incomplete.
                        self.body_stream = None;
                        self.closed = true;
                        Vec::new()
                    }
                }
            }
        }
    }

    /// Whether there is output still to be written — queued bytes or an
    /// in-progress file or stream body that has not ended.
    pub fn has_output(&self) -> bool {
        !self.outbuf.is_empty() || self.body_stream.is_some()
    }

    /// Whether a stream body is in progress: more output may appear without
    /// any input from the peer, once the stream's producer writes.
    pub fn is_streaming(&self) -> bool {
        matches!(self.body_stream, Some(OutStream::Channel { .. }))
    }

    /// Whether the connection should be closed once pending output has been
    /// written. Stays false while a body is still being sent.
    pub fn wants_close(&self) -> bool {
        self.closed && self.body_stream.is_none()
    }

    /// Whether a request has been delivered and is awaiting [`respond`](Self::respond).
    pub fn awaiting_response(&self) -> bool {
        self.pending.is_some()
    }

    /// Try to parse the next complete request from the buffered input.
    ///
    /// Returns `Ok(Some(req))` when a full request (headers + body) is
    /// available, `Ok(None)` when more bytes are needed, and `Err(..)` on a
    /// protocol violation — in which case an error response has already been
    /// queued via [`take_out`](Self::take_out) and the connection is marked for
    /// close.
    pub fn poll_request(&mut self) -> Result<Option<Request>> {
        // One response at a time: a pipelined request waits until the previous
        // response's body has been fully handed out.
        if self.closed || self.pending.is_some() || self.body_stream.is_some() {
            return Ok(None);
        }

        // Locate the end of the header block, resuming the scan where the
        // previous poll left off so a request fed one byte at a time is not
        // re-scanned from the start (which would be O(n²)). Back up by 3 bytes
        // so a `\r\n\r\n` straddling the previous boundary is still found.
        let search_from = self.head_scanned.saturating_sub(3);
        let found = if self.lenient {
            find_head_end_lenient(&self.inbuf, search_from)
        } else {
            find_subslice(&self.inbuf[search_from..], b"\r\n\r\n")
                .map(|rel| (search_from + rel, search_from + rel + 4))
        };
        let (head_end, body_start) = match found {
            Some((end, body_start)) => {
                // Resume future scans right at the terminator: while we wait for
                // the body, re-finding it then costs O(1) instead of re-scanning
                // the (possibly large) buffered body for the header terminator.
                self.head_scanned = end + 3;
                (end, body_start)
            }
            None => {
                self.head_scanned = self.inbuf.len();
                if self.inbuf.len() > self.limits.max_header_bytes {
                    return Err(self.fail(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE, "headers"));
                }
                return Ok(None);
            }
        };
        let header_block_len = head_end; // bytes before the terminator
        if header_block_len > self.limits.max_header_bytes {
            return Err(self.fail(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE, "headers"));
        }

        // Parse request line + headers from the header block.
        let head = &self.inbuf[..header_block_len];
        let raw_head = self.lenient.then(|| head.to_vec());
        let (method, target, version, headers) = match parse_head(head, self.lenient) {
            Ok(parts) => parts,
            Err(e) => {
                // Map parse errors to the right status, then fail the connection.
                let status = match &e {
                    Error::BadRequest(_) => StatusCode::BAD_REQUEST,
                    _ => StatusCode::BAD_REQUEST,
                };
                return Err(self.fail(status, "request line/headers"));
            }
        };

        if version.is_none() {
            return Err(self.fail(StatusCode::HTTP_VERSION_NOT_SUPPORTED, "version"));
        }
        let version = version.unwrap();

        // Determine body framing.
        let framing = match body_framing(&headers) {
            Ok(f) => f,
            Err(()) => return Err(self.fail(StatusCode::BAD_REQUEST, "body framing")),
        };

        // Resolve the body (may need more bytes).
        let body: Vec<u8>;
        let consumed_total: usize;
        match framing {
            BodyFraming::None => {
                body = Vec::new();
                consumed_total = body_start;
            }
            BodyFraming::Length(len) => {
                if len > self.limits.max_body_bytes {
                    return Err(self.fail(StatusCode::PAYLOAD_TOO_LARGE, "body"));
                }
                // Compute the body end with checked arithmetic: with a
                // pathologically large `max_body_bytes`, `body_start + len` could
                // otherwise wrap (release) or panic (debug), and the slice below
                // could then panic. Mirror the chunked path's checked_add.
                let Some(body_end) = body_start.checked_add(len) else {
                    return Err(self.fail(StatusCode::PAYLOAD_TOO_LARGE, "body"));
                };
                if self.inbuf.len() < body_end {
                    self.maybe_send_continue(&headers);
                    return Ok(None);
                }
                body = self.inbuf[body_start..body_end].to_vec();
                consumed_total = body_end;
            }
            BodyFraming::Chunked => {
                // Resume the incremental decoder where the previous poll stopped
                // (or start a fresh one). `body_start` is stable for the lifetime
                // of this request — `inbuf` is not drained until it completes —
                // so the decoder's offsets remain valid across polls.
                let mut dec = self.chunk.take().unwrap_or_default();
                match dec.advance(&self.inbuf[body_start..], self.limits.max_body_bytes) {
                    Ok(Some(used)) => {
                        body = std::mem::take(&mut dec.out);
                        consumed_total = body_start + used;
                    }
                    Ok(None) => {
                        self.chunk = Some(dec);
                        self.maybe_send_continue(&headers);
                        return Ok(None);
                    }
                    Err(status) => return Err(self.fail(status, "chunked body")),
                }
            }
        }

        // Commit: drop the consumed bytes and remember per-request state. The
        // header scan cursor indexes into `inbuf`, so reset it now that those
        // bytes are gone; the chunked decoder (if any) was consumed above.
        self.inbuf.drain(..consumed_total);
        self.head_scanned = 0;
        self.chunk = None;
        self.interim_sent = false;

        let keep_alive = negotiate_keep_alive(version, &headers);
        let is_head = method.is_head();
        self.pending = Some(Pending {
            version,
            keep_alive,
            is_head,
        });

        let mut req = Request::new(method, target, version, headers, body);
        req.set_raw_head(raw_head);
        Ok(Some(req))
    }

    /// Serialize `resp` for the request most recently returned by
    /// [`poll_request`](Self::poll_request).
    ///
    /// Panics if there is no request awaiting a response.
    pub fn respond(&mut self, resp: Response) {
        let meta = self
            .pending
            .take()
            .expect("respond() called with no request in flight");
        self.serialize(meta, resp);
    }

    // ---- internals ----

    /// Queue a self-contained error response and mark the connection closed.
    fn fail(&mut self, status: StatusCode, what: &'static str) -> Error {
        let meta = Pending {
            version: Version::Http11,
            keep_alive: false,
            is_head: false,
        };
        let resp = Response::status(status);
        self.pending = None;
        self.head_scanned = 0;
        self.chunk = None;
        self.serialize(meta, resp);
        self.closed = true;
        match status.code() {
            413 | 431 => Error::TooLarge(what),
            _ => Error::BadRequest(what),
        }
    }

    fn maybe_send_continue(&mut self, headers: &Headers) {
        if !self.interim_sent && headers.contains_token("expect", "100-continue") {
            self.outbuf
                .extend_from_slice(b"HTTP/1.1 100 Continue\r\n\r\n");
            self.interim_sent = true;
        }
    }

    fn serialize(&mut self, meta: Pending, mut resp: Response) {
        if let Some(head) = resp.take_raw_head() {
            self.serialize_raw(head, resp);
            return;
        }
        let reason = resp.take_reason();
        let (status, mut headers, body) = resp.into_parts();
        let bodyless = status.is_bodyless();
        let omit_body = bodyless || meta.is_head;
        let is_stream = body.is_stream();
        // A stream's length is unknown: chunked on HTTP/1.1, otherwise the body
        // runs until the connection closes.
        let chunked = is_stream && meta.version == Version::Http11;
        let close_delimited = is_stream && !chunked && !omit_body;

        // Strip hop-by-hop / framing headers a handler may have supplied so the
        // engine's own framing (Content-Length / Connection) stays authoritative
        // and no rogue Transfer-Encoding can desync the connection.
        for h in HOP_BY_HOP_HEADERS {
            headers.remove(h);
        }

        // Framing headers.
        if bodyless {
            headers.remove("Content-Length");
        } else if is_stream {
            headers.remove("Content-Length");
            if chunked {
                // Also on HEAD, so the headers match what a GET would get.
                headers.set("Transfer-Encoding", "chunked");
            }
        } else {
            // Authoritative Content-Length (handlers should not set their own).
            headers.set("Content-Length", body.len_u64().to_string());
        }

        let keep_alive = meta.keep_alive && !self.closed && !close_delimited;
        headers.set(
            "Connection",
            if keep_alive { "keep-alive" } else { "close" },
        );

        if let Some(server) = &self.server_name {
            headers.set_if_absent("Server", server.clone());
        }
        headers.set_if_absent("Date", http_date(now_secs()));

        // Status line. A custom reason phrase is used only if it is a valid
        // `reason-phrase` (no CR/LF or other controls), so handler-controlled
        // text can never split the response.
        let reason = match reason.as_deref() {
            Some(r) if is_valid_reason(r) => r,
            _ => status.reason(),
        };
        let line = format!("{} {} {}\r\n", meta.version.as_str(), status.code(), reason);
        self.outbuf.extend_from_slice(line.as_bytes());

        for (name, value) in headers.iter_bytes() {
            // Never emit a header whose name is not a valid token or whose value
            // carries CR/LF/NUL: that would allow response splitting / header
            // injection from handler-controlled data.
            if !is_token(name)
                || value
                    .iter()
                    .any(|&b| b == b'\r' || b == b'\n' || b == b'\0')
            {
                continue;
            }
            self.outbuf.extend_from_slice(name.as_bytes());
            self.outbuf.extend_from_slice(b": ");
            self.outbuf.extend_from_slice(value);
            self.outbuf.extend_from_slice(b"\r\n");
        }
        self.outbuf.extend_from_slice(b"\r\n");

        if !omit_body {
            match body.into_kind() {
                BodyKind::Bytes(bytes) => self.outbuf.extend_from_slice(&bytes),
                // Stream a file body across subsequent `take_out` calls rather
                // than buffering it. HEAD/bodyless responses fall in the
                // `omit_body` arm above, so no read happens for them.
                BodyKind::File { file, offset, len } if len > 0 => {
                    self.body_stream = Some(OutStream::File {
                        file,
                        offset,
                        remaining: len,
                    });
                }
                BodyKind::File { .. } => {}
                BodyKind::Stream(rx) => {
                    self.body_stream = Some(OutStream::Channel { rx, chunked });
                }
            }
        }
        // A HEAD/bodyless response drops a stream body here, which tells its
        // producer (via `BodySender::is_closed`) that nothing will be sent.

        if !keep_alive {
            self.closed = true;
        }
    }
}

/// An [`H1Conn`]'s state at a quiescent point, for a live connection handover
/// (see [`H1Conn::export_idle`]).
#[cfg(all(
    unix,
    feature = "upgrade",
    any(feature = "rt-threadpool", feature = "rt-mio", feature = "rt-tokio")
))]
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct H1Idle {
    /// Received plaintext not yet consumed: the start of the next request (a
    /// pipelined or partially received one), or nothing.
    pub(crate) input: Vec<u8>,
    /// Whether `100 Continue` was already sent for the request in `input`.
    pub(crate) interim_sent: bool,
}

#[cfg(all(
    unix,
    feature = "upgrade",
    any(feature = "rt-threadpool", feature = "rt-mio", feature = "rt-tokio")
))]
impl H1Conn {
    /// Capture the connection between two requests — no request awaiting a
    /// response, no response bytes queued or body being sent, not closing —
    /// so another process can carry it on with [`import_idle`](Self::import_idle).
    /// `None` when it is not at such a point. Input that is buffered but not
    /// yet a complete request travels along; the engine re-parses it from the
    /// start, so no parser state beyond the `100 Continue` flag is needed.
    pub(crate) fn export_idle(&self) -> Option<H1Idle> {
        if self.closed
            || self.pending.is_some()
            || self.body_stream.is_some()
            || !self.outbuf.is_empty()
        {
            return None;
        }
        Some(H1Idle {
            input: self.inbuf.clone(),
            interim_sent: self.interim_sent,
        })
    }

    /// Resume from an exported state on a freshly configured engine. Call
    /// [`poll_request`](Self::poll_request) afterwards: the carried input may
    /// already hold a complete request.
    pub(crate) fn import_idle(&mut self, state: H1Idle) {
        self.inbuf = state.input;
        self.interim_sent = state.interim_sent;
        self.head_scanned = 0;
        self.chunk = None;
    }
}

impl H1Conn {
    /// Send a handler-supplied head verbatim, then the body as-is, and close —
    /// see [`Response::with_raw_head`].
    fn serialize_raw(&mut self, head: Vec<u8>, resp: Response) {
        let (_, _, body) = resp.into_parts();
        self.outbuf.extend_from_slice(&head);
        match body.into_kind() {
            BodyKind::Bytes(bytes) => self.outbuf.extend_from_slice(&bytes),
            BodyKind::File { file, offset, len } if len > 0 => {
                self.body_stream = Some(OutStream::File {
                    file,
                    offset,
                    remaining: len,
                });
            }
            BodyKind::File { .. } => {}
            BodyKind::Stream(rx) => {
                self.body_stream = Some(OutStream::Channel { rx, chunked: false });
            }
        }
        // The body is delimited by closing the connection.
        self.closed = true;
    }
}

/// Lenient end-of-head search: the first blank line, where lines may end in
/// CRLF or a bare LF. Scans from `from` and returns `(head_end, body_start)`:
/// the head is `buf[..head_end]` (without the final line's terminator) and the
/// body starts at `body_start`.
fn find_head_end_lenient(buf: &[u8], from: usize) -> Option<(usize, usize)> {
    let mut i = from;
    while i < buf.len() {
        let lf = i + buf[i..].iter().position(|&b| b == b'\n')?;
        // The line before this LF ends here (dropping its CR, if any).
        let line_end = if lf > 0 && buf[lf - 1] == b'\r' {
            lf - 1
        } else {
            lf
        };
        match buf.get(lf + 1) {
            Some(b'\n') => return Some((line_end, lf + 2)),
            Some(b'\r') if buf.get(lf + 2) == Some(&b'\n') => return Some((line_end, lf + 3)),
            _ => {}
        }
        i = lf + 1;
    }
    None
}

/// How a request body is delimited.
enum BodyFraming {
    None,
    Length(usize),
    Chunked,
}

/// Decide body framing from headers, rejecting the smuggling-prone combination
/// of both `Transfer-Encoding` and `Content-Length`.
fn body_framing(headers: &Headers) -> std::result::Result<BodyFraming, ()> {
    let has_te = headers.contains("transfer-encoding");
    let has_cl = headers.contains("content-length");

    if has_te && has_cl {
        return Err(());
    }
    if has_te {
        // RFC 9112 §6.1: if `Transfer-Encoding` is present, `chunked` must be the
        // final coding, or the message length is undeterminable. Reject anything
        // else (an unknown final coding, a non-final `chunked`, or `chunked`
        // spread across multiple TE fields) rather than guessing the framing.
        return match final_coding_is_chunked(headers) {
            true => Ok(BodyFraming::Chunked),
            false => Err(()),
        };
    }
    // Multiple Content-Length values must agree.
    let mut len: Option<usize> = None;
    for v in headers.get_all("content-length") {
        // Require a non-empty, all-ASCII-digit value: `parse()` would otherwise
        // accept a leading `+` and assorted Unicode whitespace/digits.
        let v = v.trim();
        if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
            return Err(());
        }
        let parsed: usize = v.parse().map_err(|_| ())?;
        match len {
            Some(prev) if prev != parsed => return Err(()),
            _ => len = Some(parsed),
        }
    }
    match len {
        Some(0) | None => Ok(BodyFraming::None),
        Some(n) => Ok(BodyFraming::Length(n)),
    }
}

/// Whether the `Transfer-Encoding` header(s) name `chunked` as the FINAL coding
/// and nowhere else, per RFC 9112 §6.1.
///
/// The codings across every `Transfer-Encoding` field are concatenated in order
/// (multiple fields are equivalent to one comma-joined field). `chunked` is
/// accepted only when it is exactly the last coding; if it also appears as a
/// non-final coding (which would mean the body is chunked more than once, i.e.
/// framing is ambiguous), or appears in more than one field, we reject.
fn final_coding_is_chunked(headers: &Headers) -> bool {
    let mut codings: Vec<&str> = Vec::new();
    for v in headers.get_all("transfer-encoding") {
        for tok in v.split(',') {
            let tok = tok.trim();
            if !tok.is_empty() {
                codings.push(tok);
            }
        }
    }
    let chunked_count = codings
        .iter()
        .filter(|t| t.eq_ignore_ascii_case("chunked"))
        .count();
    // `chunked` must appear exactly once, and it must be the final coding.
    chunked_count == 1
        && codings
            .last()
            .is_some_and(|t| t.eq_ignore_ascii_case("chunked"))
}

/// Negotiate connection persistence per RFC 9112 §9.3.
fn negotiate_keep_alive(version: Version, headers: &Headers) -> bool {
    if headers.contains_token("connection", "close") {
        return false;
    }
    if headers.contains_token("connection", "keep-alive") {
        return true;
    }
    version.default_keep_alive()
}

/// Parse the request line and header fields from the header block (the bytes
/// before the terminating CRLFCRLF).
///
/// With `lenient`, bare LF line endings and colon-less header lines are accepted
/// (see [`H1Conn::set_lenient`]).
fn parse_head(head: &[u8], lenient: bool) -> Result<(Method, String, Option<Version>, Headers)> {
    // Reject any bare CR or bare LF in the header block: every CR must be
    // immediately followed by LF and every LF immediately preceded by CR.
    // A stray `\n`/`\r` inside a field would otherwise enable request
    // smuggling / response splitting downstream (RFC 9112 §2.2). Lenient mode
    // tolerates bare LF line endings but never a bare CR.
    for (i, &b) in head.iter().enumerate() {
        if b == b'\r' {
            if head.get(i + 1) != Some(&b'\n') {
                return Err(Error::BadRequest("bare CR in header block"));
            }
        } else if !lenient && b == b'\n' && (i == 0 || head[i - 1] != b'\r') {
            return Err(Error::BadRequest("bare LF in header block"));
        }
    }

    let mut lines = head
        .split(|&b| b == b'\n')
        .map(|l| l.strip_suffix(b"\r").unwrap_or(l));

    // The request line must be text; header values may carry obs-text bytes.
    let request_line = lines.next().ok_or(Error::BadRequest("empty request"))?;
    let request_line = std::str::from_utf8(request_line)
        .map_err(|_| Error::BadRequest("non-UTF-8 request line"))?;
    let mut parts = request_line.split(' ');
    let method = parts.next().ok_or(Error::BadRequest("no method"))?;
    let target = parts.next().ok_or(Error::BadRequest("no target"))?;
    let version_tok = parts.next().ok_or(Error::BadRequest("no version"))?;
    if parts.next().is_some() {
        return Err(Error::BadRequest("trailing request-line tokens"));
    }
    if method.is_empty() || target.is_empty() {
        return Err(Error::BadRequest("empty request-line token"));
    }
    // Reject control characters in the request target. CR/LF/SP are already
    // excluded (they delimit the request line / header block), but NUL, TAB,
    // DEL and other C0 controls must not slip through into the target, where
    // they could enable smuggling or corrupt downstream routing.
    if target.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(Error::BadRequest("control character in request target"));
    }

    let method = Method::parse(method);
    let version = Version::parse(version_tok);

    let mut headers = Headers::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        // Reject obsolete line folding (leading whitespace continuation).
        if line[0] == b' ' || line[0] == b'\t' {
            return Err(Error::BadRequest("obsolete header folding"));
        }
        if headers.len() >= MAX_HEADER_FIELDS {
            return Err(Error::BadRequest("too many header fields"));
        }
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            if lenient && is_valid_field_value(line) {
                // Keep the whole line as a valueless field; the exact bytes
                // remain available through `Request::raw_head`.
                headers.append_bytes(String::from_utf8_lossy(line).into_owned(), Vec::new());
                continue;
            }
            return Err(Error::BadRequest("header without colon"));
        };
        // The field name must be a valid RFC 9110 token, validated on the
        // UNtrimmed name: whitespace between the name and the colon is illegal.
        // A token is ASCII, so the conversion cannot fail once it passes.
        let name = std::str::from_utf8(&line[..colon])
            .ok()
            .filter(|n| is_token(n))
            .ok_or(Error::BadRequest("invalid header name"))?;
        let value = trim_ows(&line[colon + 1..]);
        if !is_valid_field_value(value) {
            return Err(Error::BadRequest("invalid header value"));
        }
        headers.append_bytes(name, value);
    }

    Ok((method, target.to_owned(), version, headers))
}

/// Strip optional whitespace (SP / HTAB) from both ends of a field value.
fn trim_ows(mut v: &[u8]) -> &[u8] {
    while let [b' ' | b'\t', rest @ ..] = v {
        v = rest;
    }
    while let [rest @ .., b' ' | b'\t'] = v {
        v = rest;
    }
    v
}

/// Incremental decoder for a chunked request body.
///
/// Unlike a one-shot decoder, this persists its progress (`pos`, the decoded
/// `out` accumulator, and the in-chunk `state`) across calls to [`advance`].
/// Each call resumes where the previous one stopped and only processes
/// newly-arrived bytes, so a body fed one byte at a time costs O(n) total work
/// rather than O(n²) from re-decoding the whole region every poll.
///
/// [`advance`]: ChunkDecoder::advance
#[derive(Debug, Default)]
struct ChunkDecoder {
    /// Bytes of the body region already consumed (parse cursor).
    pos: usize,
    /// Decoded body accumulated so far.
    out: Vec<u8>,
    /// What part of a chunk we are currently in.
    state: ChunkState,
}

/// The position within the chunked grammar that [`ChunkDecoder`] is resuming at.
#[derive(Debug, Default)]
enum ChunkState {
    /// Awaiting (the rest of) a chunk-size line.
    #[default]
    Size,
    /// In a chunk's data: `remaining` data bytes still to copy.
    Data { remaining: usize },
    /// Awaiting the CRLF that terminates a chunk's data.
    DataCrlf,
    /// In the trailer section that follows the terminating zero-length chunk;
    /// `start` is the body offset where the trailer section began (used to bound
    /// it against [`MAX_TRAILER_BYTES`]).
    Trailer { start: usize },
}

impl ChunkDecoder {
    /// Advance the decode over `data` (the full body region as buffered so far).
    ///
    /// Returns `Ok(Some(consumed))` once the terminating zero-length chunk and
    /// its trailer section have arrived (`consumed` is the number of body-region
    /// bytes the body occupies, and [`out`](Self::out) holds the decoded body),
    /// `Ok(None)` if more bytes are needed, or `Err(status)` on a malformed or
    /// oversized body. Every security check matches the one-shot decoder; only
    /// the incrementality differs.
    fn advance(
        &mut self,
        data: &[u8],
        max_body: usize,
    ) -> std::result::Result<Option<usize>, StatusCode> {
        loop {
            match self.state {
                ChunkState::Size => {
                    // Chunk size line. Bound how far we'll scan for its CRLF so a
                    // peer that never terminates the line (or pads it with
                    // megabytes of chunk extensions) cannot make us buffer
                    // without bound.
                    let eol = match find_subslice(&data[self.pos..], b"\r\n") {
                        Some(eol) => eol,
                        None => {
                            if data.len() - self.pos > MAX_CHUNK_LINE_BYTES {
                                return Err(StatusCode::BAD_REQUEST);
                            }
                            return Ok(None);
                        }
                    };
                    if eol > MAX_CHUNK_LINE_BYTES {
                        return Err(StatusCode::BAD_REQUEST);
                    }
                    let size_line = &data[self.pos..self.pos + eol];
                    // Strip any chunk extensions after ';'.
                    let hex = match size_line.iter().position(|&b| b == b';') {
                        Some(i) => &size_line[..i],
                        None => size_line,
                    };
                    let hex = std::str::from_utf8(hex).map_err(|_| StatusCode::BAD_REQUEST)?;
                    let hex = hex.trim();
                    // Require a non-empty run of hex digits: this both rejects
                    // garbage and surfaces a too-large value as a parse error
                    // rather than wrapping.
                    if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                        return Err(StatusCode::BAD_REQUEST);
                    }
                    // A value that does not fit in usize (e.g. `fffffffffffffff0`
                    // on a 32-bit target, or 17+ hex digits anywhere) parses to
                    // Err here rather than overflowing.
                    let size =
                        usize::from_str_radix(hex, 16).map_err(|_| StatusCode::BAD_REQUEST)?;
                    // Cap a single chunk immediately: this both enforces the body
                    // limit and keeps every subsequent arithmetic operation far
                    // from overflow.
                    if size > max_body {
                        return Err(StatusCode::PAYLOAD_TOO_LARGE);
                    }
                    let after_size = self.pos + eol + 2;

                    if size == 0 {
                        // Last chunk: consume the whole trailer section
                        // `*(field CRLF) CRLF` so trailer bytes are not left to be
                        // misread as the next request.
                        self.pos = after_size;
                        self.state = ChunkState::Trailer { start: after_size };
                        continue;
                    }

                    // Enforce the cumulative body limit with checked arithmetic.
                    match self.out.len().checked_add(size) {
                        Some(total) if total <= max_body => {}
                        _ => return Err(StatusCode::PAYLOAD_TOO_LARGE),
                    }
                    self.pos = after_size;
                    self.state = ChunkState::Data { remaining: size };
                }
                ChunkState::Data { remaining } => {
                    // Copy only the newly-arrived slice of this chunk's data; the
                    // already-copied prefix is never revisited.
                    let avail = data.len() - self.pos;
                    let take = remaining.min(avail);
                    self.out.extend_from_slice(&data[self.pos..self.pos + take]);
                    self.pos += take;
                    let left = remaining - take;
                    if left > 0 {
                        self.state = ChunkState::Data { remaining: left };
                        return Ok(None);
                    }
                    self.state = ChunkState::DataCrlf;
                }
                ChunkState::DataCrlf => {
                    // Each chunk's data is followed by a literal CRLF.
                    if data.len() < self.pos + 2 {
                        return Ok(None);
                    }
                    if &data[self.pos..self.pos + 2] != b"\r\n" {
                        return Err(StatusCode::BAD_REQUEST);
                    }
                    self.pos += 2;
                    self.state = ChunkState::Size;
                }
                ChunkState::Trailer { start } => {
                    // Consume the trailer section `*(field CRLF) CRLF`, resuming at
                    // `self.pos`. Bounded against MAX_TRAILER_BYTES so a peer
                    // cannot stream trailers forever.
                    loop {
                        if self.pos.saturating_sub(start) > MAX_TRAILER_BYTES {
                            return Err(StatusCode::BAD_REQUEST);
                        }
                        match find_subslice(&data[self.pos..], b"\r\n") {
                            None => {
                                // Incomplete; bound how much we'll buffer waiting.
                                if data.len() - start > MAX_TRAILER_BYTES {
                                    return Err(StatusCode::BAD_REQUEST);
                                }
                                return Ok(None);
                            }
                            // An empty line terminates the trailer section.
                            Some(0) => return Ok(Some(self.pos + 2)),
                            // A trailer field line; skip it (trailers are not surfaced).
                            Some(eol) => self.pos += eol + 2,
                        }
                    }
                }
            }
        }
    }
}

/// Maximum number of header fields accepted in a single request.
const MAX_HEADER_FIELDS: usize = 100;

/// Maximum length of a single chunk-size line (size + extensions), in bytes.
const MAX_CHUNK_LINE_BYTES: usize = 16 * 1024;

/// Maximum size of the trailer section after the terminating zero-length chunk.
const MAX_TRAILER_BYTES: usize = 8 * 1024;

/// Hop-by-hop / framing headers that must never be forwarded from a handler's
/// response: the engine owns connection framing, so these are stripped before
/// serialization (RFC 9110 §7.6.1, plus the de-facto `proxy-connection`).
const HOP_BY_HOP_HEADERS: [&str; 7] = [
    "transfer-encoding",
    "connection",
    "keep-alive",
    "upgrade",
    "te",
    "trailer",
    "proxy-connection",
];

/// Whether `b` is an RFC 9110 `tchar` (a valid character in a `token`).
fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// Whether `s` is a non-empty RFC 9110 `token` (used for field names).
fn is_token(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(is_tchar)
}

/// Whether `s` is a valid field value: no control characters (0x00-0x1F) other
/// than HTAB, and no DEL (0x7F). obs-text (0x80-0xFF) is permitted.
fn is_valid_field_value(s: &[u8]) -> bool {
    s.iter().all(|&b| (b >= 0x20 && b != 0x7f) || b == b'\t')
}

/// Whether `s` is a valid `reason-phrase` (RFC 9112 §4): HTAB, SP, visible
/// ASCII and obs-text only.
fn is_valid_reason(s: &str) -> bool {
    is_valid_field_value(s.as_bytes())
}

/// Find the first occurrence of `needle` in `haystack`.
///
/// Scans for the needle's first byte and only then compares the full needle, so
/// for the short `\r\n` / `\r\n\r\n` needles used here it is a single linear
/// pass rather than the O(n·m) `windows().position()` it replaces.
fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    let nlen = needle.len();
    if nlen == 0 || haystack.len() < nlen {
        return None;
    }
    let first = needle[0];
    let last_start = haystack.len() - nlen;
    let mut i = 0;
    while i <= last_start {
        // Jump straight to the next occurrence of the needle's first byte.
        let off = haystack[i..=last_start].iter().position(|&b| b == first)?;
        let cand = i + off;
        if haystack[cand..cand + nlen] == *needle {
            return Some(cand);
        }
        i = cand + 1;
    }
    None
}

/// Current Unix time in whole seconds (0 if the clock is before the epoch).
fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Format a Unix timestamp (seconds since the epoch) as an RFC 9110
/// IMF-fixdate, e.g. `Sun, 06 Nov 1994 08:49:37 GMT` — the format of the `Date`,
/// `Last-Modified` and `Expires` headers.
pub fn http_date(secs: u64) -> String {
    const WDAY: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MON: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];

    let days = (secs / 86_400) as i64;
    let tod = secs % 86_400;
    let (h, mi, s) = (tod / 3600, (tod % 3600) / 60, tod % 60);

    // Howard Hinnant's civil-from-days algorithm.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let day = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let month = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    if month <= 2 {
        year += 1;
    }

    let wday = ((days % 7 + 7) % 7 + 4) % 7; // 1970-01-01 was a Thursday

    format!(
        "{}, {:02} {} {:04} {:02}:{:02}:{:02} GMT",
        WDAY[wday as usize],
        day,
        MON[(month - 1) as usize],
        year,
        h,
        mi,
        s,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::Body;

    /// Write `data` to a fresh temp file and return it opened read-only.
    fn temp_file(data: &[u8]) -> Arc<File> {
        use std::io::Write;
        let path = std::env::temp_dir().join(format!(
            "httpsd-h1-stream-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let mut f = File::create(&path).unwrap();
        f.write_all(data).unwrap();
        f.sync_all().unwrap();
        let opened = File::open(&path).unwrap();
        let _ = std::fs::remove_file(&path); // unlinked; fd keeps it alive
        Arc::new(opened)
    }

    static COUNTER: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

    /// Drain a connection's output fully (headers + every streamed body chunk),
    /// asserting it returns a result for each chunk while `has_output` is true.
    fn drain_all(conn: &mut H1Conn) -> Vec<u8> {
        let mut out = Vec::new();
        while conn.has_output() {
            let chunk = conn.take_out();
            if chunk.is_empty() {
                break;
            }
            out.extend_from_slice(&chunk);
        }
        out
    }

    #[test]
    fn streams_multichunk_file_with_correct_length() {
        // Larger than STREAM_CHUNK so it must be served across several drains.
        let n = 5 * STREAM_CHUNK + 123;
        let data: Vec<u8> = (0..n).map(|i| (i % 251) as u8).collect();
        let file = temp_file(&data);

        let mut c = H1Conn::default();
        let _ = drive(&mut c, b"GET / HTTP/1.1\r\nConnection: close\r\n\r\n").unwrap();
        c.respond(Response::new(StatusCode::OK).body(Body::file(file, 0, n as u64)));

        let out = drain_all(&mut c);
        let split = find_subslice(&out, b"\r\n\r\n").unwrap() + 4;
        let head = String::from_utf8(out[..split].to_vec()).unwrap();
        assert!(
            head.contains(&format!("Content-Length: {n}\r\n")),
            "head: {head}"
        );
        assert_eq!(&out[split..], &data[..], "streamed body must be byte-exact");
    }

    #[test]
    fn streams_file_range_span_only() {
        let data: Vec<u8> = (0..(2 * STREAM_CHUNK)).map(|i| (i % 256) as u8).collect();
        let file = temp_file(&data);
        let (start, len) = (1000u64, (STREAM_CHUNK + 7) as u64);

        let mut c = H1Conn::default();
        let _ = drive(&mut c, b"GET / HTTP/1.1\r\nConnection: close\r\n\r\n").unwrap();
        c.respond(Response::new(StatusCode::PARTIAL_CONTENT).body(Body::file(file, start, len)));

        let out = drain_all(&mut c);
        let split = find_subslice(&out, b"\r\n\r\n").unwrap() + 4;
        assert_eq!(
            &out[split..],
            &data[start as usize..(start + len) as usize],
            "range body must be exactly the requested span"
        );
    }

    #[test]
    fn head_file_sends_length_but_no_body() {
        let data = vec![7u8; 3 * STREAM_CHUNK];
        let file = temp_file(&data);

        let mut c = H1Conn::default();
        let _ = drive(&mut c, b"HEAD / HTTP/1.1\r\nConnection: close\r\n\r\n").unwrap();
        c.respond(Response::new(StatusCode::OK).body(Body::file(file, 0, data.len() as u64)));

        let out = drain_all(&mut c);
        let text = String::from_utf8(out).unwrap();
        assert!(
            text.contains(&format!("Content-Length: {}\r\n", data.len())),
            "head: {text}"
        );
        assert!(text.ends_with("\r\n\r\n"), "HEAD must send no body: {text}");
    }

    fn drive(conn: &mut H1Conn, input: &[u8]) -> Option<Request> {
        conn.feed(input);
        conn.poll_request().unwrap()
    }

    #[test]
    fn parses_simple_get() {
        let mut c = H1Conn::default();
        let req = drive(&mut c, b"GET /hello?x=1 HTTP/1.1\r\nHost: a\r\n\r\n").unwrap();
        assert_eq!(req.method(), &Method::Get);
        assert_eq!(req.path(), "/hello");
        assert_eq!(req.query(), Some("x=1"));
        assert_eq!(req.host(), Some("a"));
        assert!(req.body().is_empty());
    }

    #[test]
    fn waits_for_full_body() {
        let mut c = H1Conn::default();
        c.feed(b"POST / HTTP/1.1\r\nContent-Length: 5\r\n\r\nab");
        assert!(c.poll_request().unwrap().is_none());
        c.feed(b"cde");
        let req = c.poll_request().unwrap().unwrap();
        assert_eq!(req.body(), b"abcde");
    }

    #[test]
    fn decodes_chunked() {
        let mut c = H1Conn::default();
        let req = drive(
            &mut c,
            b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
        )
        .unwrap();
        assert_eq!(req.body(), b"hello");
    }

    #[test]
    fn keep_alive_default_by_version() {
        let mut c = H1Conn::default();
        let req = drive(&mut c, b"GET / HTTP/1.1\r\n\r\n").unwrap();
        assert!(negotiate_keep_alive(req.version(), req.headers()));
        let mut c = H1Conn::default();
        let req = drive(&mut c, b"GET / HTTP/1.0\r\n\r\n").unwrap();
        assert!(!negotiate_keep_alive(req.version(), req.headers()));
    }

    #[test]
    fn serializes_response_with_framing() {
        let mut c = H1Conn::default();
        let _ = drive(&mut c, b"GET / HTTP/1.1\r\nConnection: close\r\n\r\n").unwrap();
        c.respond(Response::text("hi"));
        let out = String::from_utf8(c.take_out()).unwrap();
        assert!(out.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(out.contains("Content-Length: 2\r\n"));
        assert!(out.contains("Connection: close\r\n"));
        assert!(out.ends_with("\r\n\r\nhi"));
        assert!(c.wants_close());
    }

    #[test]
    fn head_omits_body_keeps_length() {
        let mut c = H1Conn::default();
        let _ = drive(&mut c, b"HEAD / HTTP/1.1\r\n\r\n").unwrap();
        c.respond(Response::text("hello"));
        let out = String::from_utf8(c.take_out()).unwrap();
        assert!(out.contains("Content-Length: 5\r\n"));
        assert!(out.ends_with("\r\n\r\n")); // no body
    }

    #[test]
    fn rejects_te_and_cl_together() {
        let mut c = H1Conn::default();
        c.feed(b"POST / HTTP/1.1\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n");
        assert!(c.poll_request().is_err());
        assert!(c.wants_close());
        let out = String::from_utf8(c.take_out()).unwrap();
        assert!(out.starts_with("HTTP/1.1 400"));
    }

    #[test]
    fn chunked_with_real_trailer_parses_and_drains() {
        let mut c = H1Conn::default();
        let req = drive(
            &mut c,
            b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nA: 1\r\n\r\n",
        )
        .unwrap();
        assert_eq!(req.body(), b"hello");
        // The trailer must be fully consumed: nothing left to misparse.
        assert!(c.inbuf.is_empty());
    }

    #[test]
    fn chunked_partial_trailer_waits() {
        let mut c = H1Conn::default();
        // Final empty line (CRLF terminating the trailer section) not yet sent.
        c.feed(b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nA: 1\r\n");
        assert!(c.poll_request().unwrap().is_none());
        c.feed(b"\r\n");
        let req = c.poll_request().unwrap().unwrap();
        assert_eq!(req.body(), b"hello");
        assert!(c.inbuf.is_empty());
    }

    #[test]
    fn chunked_trailer_bytes_not_smuggled_as_next_request() {
        let mut c = H1Conn::default();
        // Without proper trailer consumption the `GET /evil` line would be left
        // in the buffer and parsed as a second request.
        c.feed(
            b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n\
              0\r\nX: y\r\n\r\nGET /evil HTTP/1.1\r\nHost: a\r\n\r\n",
        );
        let _ = c.poll_request().unwrap().unwrap();
        c.respond(Response::text("ok"));
        let next = c.poll_request().unwrap().unwrap();
        // The smuggled request is parsed only because the client legitimately
        // pipelined it after a *complete* trailer section.
        assert_eq!(next.path(), "/evil");
    }

    #[test]
    fn chunked_huge_size_is_rejected_not_panicking() {
        let mut c = H1Conn::default();
        c.feed(b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\nfffffffffffffff0\r\n");
        let err = c.poll_request();
        assert!(err.is_err());
        let out = String::from_utf8(c.take_out()).unwrap();
        assert!(out.starts_with("HTTP/1.1 413"));
    }

    #[test]
    fn chunked_non_hex_size_is_rejected() {
        let mut c = H1Conn::default();
        c.feed(b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n+5\r\nhello\r\n0\r\n\r\n");
        assert!(c.poll_request().is_err());
    }

    #[test]
    fn chunked_oversized_size_line_is_rejected() {
        let mut c = H1Conn::default();
        c.feed(b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n");
        // A chunk-size line with a never-ending extension and no CRLF.
        let mut huge = b"1;".to_vec();
        huge.extend(std::iter::repeat_n(b'a', MAX_CHUNK_LINE_BYTES + 16));
        c.feed(&huge);
        assert!(c.poll_request().is_err());
    }

    #[test]
    fn rejects_bare_lf_in_headers() {
        let mut c = H1Conn::default();
        // Bare LF after the Host value, then the proper terminator.
        c.feed(b"GET / HTTP/1.1\r\nHost: a\nX: y\r\n\r\n");
        assert!(c.poll_request().is_err());
    }

    #[test]
    fn rejects_control_char_in_header_value() {
        let mut c = H1Conn::default();
        c.feed(b"GET / HTTP/1.1\r\nX: a\x01b\r\n\r\n");
        assert!(c.poll_request().is_err());
    }

    #[test]
    fn rejects_non_token_header_name() {
        let mut c = H1Conn::default();
        c.feed(b"GET / HTTP/1.1\r\nBad Name: x\r\n\r\n");
        assert!(c.poll_request().is_err());
    }

    #[test]
    fn rejects_too_many_header_fields() {
        let mut c = H1Conn::default();
        let mut req = b"GET / HTTP/1.1\r\n".to_vec();
        for i in 0..(MAX_HEADER_FIELDS + 5) {
            req.extend_from_slice(format!("X-{i}: v\r\n").as_bytes());
        }
        req.extend_from_slice(b"\r\n");
        c.feed(&req);
        assert!(c.poll_request().is_err());
    }

    #[test]
    fn rejects_non_digit_content_length() {
        let mut c = H1Conn::default();
        c.feed(b"POST / HTTP/1.1\r\nContent-Length: +5\r\n\r\nhello");
        assert!(c.poll_request().is_err());
    }

    #[test]
    fn serialize_strips_handler_transfer_encoding_and_injection() {
        let mut c = H1Conn::default();
        let _ = drive(&mut c, b"GET / HTTP/1.1\r\nConnection: close\r\n\r\n").unwrap();
        let mut resp = Response::text("hi");
        resp.headers_mut().set("Transfer-Encoding", "chunked");
        resp.headers_mut().set("X-Evil", "a\r\nInjected: 1");
        c.respond(resp);
        let out = String::from_utf8(c.take_out()).unwrap();
        assert!(!out.to_ascii_lowercase().contains("transfer-encoding"));
        assert!(!out.contains("Injected: 1"));
        assert!(out.contains("Content-Length: 2\r\n"));
    }

    #[test]
    fn chunked_byte_by_byte_matches_all_at_once() {
        // A body with multiple chunks, a chunk extension, and a real trailer.
        let req_bytes: &[u8] = b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n\
            5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\nX: y\r\n\r\n";

        // All at once.
        let mut c_all = H1Conn::default();
        c_all.feed(req_bytes);
        let req_all = c_all.poll_request().unwrap().unwrap();
        assert_eq!(req_all.body(), b"hello world");
        assert!(c_all.inbuf.is_empty());

        // One byte at a time: must yield the identical parse and leave inbuf clean.
        let mut c_inc = H1Conn::default();
        let mut got = None;
        for &b in req_bytes {
            c_inc.feed(&[b]);
            if let Some(r) = c_inc.poll_request().unwrap() {
                got = Some(r);
            }
        }
        let req_inc = got.expect("incremental feed never completed the request");
        assert_eq!(req_inc.body(), req_all.body());
        assert_eq!(req_inc.method(), req_all.method());
        assert_eq!(req_inc.path(), req_all.path());
        assert!(
            c_inc.inbuf.is_empty(),
            "inbuf must be drained clean after incremental parse"
        );
        // The decode state must have been cleared once the request completed.
        assert!(c_inc.chunk.is_none());
        assert_eq!(c_inc.head_scanned, 0);
    }

    #[test]
    fn large_header_block_byte_by_byte_parses() {
        let mut req = b"GET / HTTP/1.1\r\n".to_vec();
        // ~40 KiB of header fields, under both the 64 KiB byte cap and the
        // MAX_HEADER_FIELDS count cap.
        for i in 0..50 {
            req.extend_from_slice(format!("X-Pad-{i}: {}\r\n", "v".repeat(800)).as_bytes());
        }
        req.extend_from_slice(b"Host: a\r\n\r\n");

        let mut c = H1Conn::default();
        let mut got = None;
        for &b in &req {
            c.feed(&[b]);
            if let Some(r) = c.poll_request().unwrap() {
                got = Some(r);
            }
        }
        let req = got.expect("terminator never found under byte-by-byte feed");
        assert_eq!(req.method(), &Method::Get);
        assert_eq!(req.host(), Some("a"));
        assert!(c.inbuf.is_empty());
    }

    #[test]
    fn chunked_huge_size_rejected_under_incremental_feed() {
        let bytes: &[u8] =
            b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\nfffffffffffffff0\r\n";
        let mut c = H1Conn::default();
        let mut err = false;
        for &b in bytes {
            c.feed(&[b]);
            match c.poll_request() {
                Ok(_) => {}
                Err(_) => {
                    err = true;
                    break;
                }
            }
        }
        assert!(err, "malicious chunk size must be rejected (no panic)");
        let out = String::from_utf8(c.take_out()).unwrap();
        assert!(out.starts_with("HTTP/1.1 413"));
    }

    #[test]
    fn chunked_large_body_byte_by_byte_completes() {
        // A bounded-work proof: an O(n²) re-decode of a 200 KiB body fed one byte
        // at a time would be ~40 billion byte-copies; the incremental decoder
        // copies each body byte exactly once, so this finishes promptly.
        const N: usize = 200 * 1024;
        let mut body = Vec::with_capacity(N);
        for i in 0..N {
            body.push(b'a' + (i % 26) as u8);
        }
        let mut req = b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        req.extend_from_slice(format!("{:x}\r\n", N).as_bytes());
        req.extend_from_slice(&body);
        req.extend_from_slice(b"\r\n0\r\n\r\n");

        let mut c = H1Conn::default();
        let mut got = None;
        for &b in &req {
            c.feed(&[b]);
            if let Some(r) = c.poll_request().unwrap() {
                got = Some(r);
            }
        }
        let req = got.expect("large chunked body never completed");
        assert_eq!(req.body().len(), N);
        assert_eq!(req.body(), &body[..]);
        assert!(c.inbuf.is_empty());
    }

    #[test]
    fn find_subslice_linear_correctness() {
        assert_eq!(find_subslice(b"", b"\r\n"), None);
        assert_eq!(find_subslice(b"\r\n", b"\r\n"), Some(0));
        assert_eq!(find_subslice(b"ab\r\ncd", b"\r\n"), Some(2));
        assert_eq!(find_subslice(b"a\rb\r\nc", b"\r\n"), Some(3));
        assert_eq!(find_subslice(b"x\r\n\r\ny", b"\r\n\r\n"), Some(1));
        assert_eq!(find_subslice(b"\r\n\r", b"\r\n\r\n"), None);
        assert_eq!(find_subslice(b"abc", b"abc"), Some(0));
        assert_eq!(find_subslice(b"aabc", b"abc"), Some(1));
        assert_eq!(find_subslice(b"ab", b"abc"), None);
        assert_eq!(find_subslice(b"hello", b"l"), Some(2));
        assert_eq!(find_subslice(b"hello", b""), None);
    }

    #[test]
    fn huge_content_length_does_not_panic() {
        // A Content-Length near usize::MAX combined with an operator-set body
        // limit near usize::MAX would make `body_start + len` overflow. The
        // checked_add must turn that into a 413 rather than panicking/wrapping.
        let limits = Limits {
            max_header_bytes: 64 * 1024,
            max_body_bytes: usize::MAX,
        };
        let mut c = H1Conn::new(limits);
        c.feed(format!("POST / HTTP/1.1\r\nContent-Length: {}\r\n\r\n", usize::MAX).as_bytes());
        let res = c.poll_request();
        assert!(res.is_err(), "overflowing body length must be rejected");
        let out = String::from_utf8(c.take_out()).unwrap();
        assert!(out.starts_with("HTTP/1.1 413"), "expected 413, got: {out}");
    }

    #[test]
    fn te_chunked_not_final_coding_rejected() {
        // `chunked` is not the final coding: message length is undeterminable,
        // so this must be a 400 (RFC 9112 §6.1).
        let mut c = H1Conn::default();
        c.feed(b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked, gzip\r\n\r\n");
        assert!(c.poll_request().is_err());
        assert!(c.wants_close());
        let out = String::from_utf8(c.take_out()).unwrap();
        assert!(out.starts_with("HTTP/1.1 400"), "expected 400, got: {out}");
    }

    #[test]
    fn te_chunked_as_final_coding_accepted() {
        // `chunked` as the last coding is valid framing and must decode.
        let mut c = H1Conn::default();
        let req = drive(
            &mut c,
            b"POST / HTTP/1.1\r\nTransfer-Encoding: gzip, chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
        )
        .unwrap();
        assert_eq!(req.body(), b"hello");
    }

    #[test]
    fn te_chunked_in_two_fields_rejected() {
        // `chunked` appearing in more than one TE field is ambiguous framing.
        let mut c = H1Conn::default();
        c.feed(
            b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n",
        );
        assert!(c.poll_request().is_err());
    }

    #[test]
    fn target_with_control_byte_rejected() {
        // An embedded NUL (a C0 control) in the request target must be a 400.
        let mut c = H1Conn::default();
        c.feed(b"GET /a\x00b HTTP/1.1\r\nHost: a\r\n\r\n");
        assert!(c.poll_request().is_err());
        let out = String::from_utf8(c.take_out()).unwrap();
        assert!(out.starts_with("HTTP/1.1 400"), "expected 400, got: {out}");
    }

    #[test]
    fn target_with_tab_byte_rejected() {
        // A TAB (0x09) in the target must also be rejected.
        let mut c = H1Conn::default();
        c.feed(b"GET /a\tb HTTP/1.1\r\nHost: a\r\n\r\n");
        assert!(c.poll_request().is_err());
    }

    #[test]
    fn custom_reason_phrase_is_sent() {
        let mut c = H1Conn::default();
        let _ = drive(&mut c, b"GET / HTTP/1.1\r\n\r\n").unwrap();
        c.respond(Response::new(StatusCode::from(299)).with_reason("My Reason"));
        let out = String::from_utf8(c.take_out()).unwrap();
        assert!(out.starts_with("HTTP/1.1 299 My Reason\r\n"), "{out}");
    }

    #[test]
    fn reason_with_crlf_falls_back_to_default() {
        let mut c = H1Conn::default();
        let _ = drive(&mut c, b"GET / HTTP/1.1\r\n\r\n").unwrap();
        c.respond(Response::new(StatusCode::OK).with_reason("x\r\nInjected: 1"));
        let out = String::from_utf8(c.take_out()).unwrap();
        assert!(out.starts_with("HTTP/1.1 200 OK\r\n"), "{out}");
        assert!(!out.contains("Injected"));
    }

    #[test]
    fn obs_text_header_values_round_trip() {
        let mut c = H1Conn::default();
        let req = drive(&mut c, b"GET / HTTP/1.1\r\nX-Name: caf\xe9\r\n\r\n").unwrap();
        assert_eq!(req.headers().get_bytes("x-name"), Some(&b"caf\xe9"[..]));
        let mut resp = Response::new(StatusCode::OK);
        resp.headers_mut().append_bytes(
            "Content-Disposition",
            b"attachment; filename=\"caf\xe9\"".to_vec(),
        );
        c.respond(resp);
        let out = c.take_out();
        assert!(
            find_subslice(
                &out,
                b"Content-Disposition: attachment; filename=\"caf\xe9\"\r\n"
            )
            .is_some()
        );
    }

    #[test]
    fn stream_body_is_chunked_on_http11() {
        let mut c = H1Conn::default();
        let _ = drive(&mut c, b"GET / HTTP/1.1\r\n\r\n").unwrap();
        let (tx, body) = Body::channel();
        c.respond(Response::new(StatusCode::OK).body(body));
        let head = String::from_utf8(c.take_out()).unwrap();
        assert!(head.contains("Transfer-Encoding: chunked\r\n"), "{head}");
        assert!(!head.contains("Content-Length"));
        assert!(c.is_streaming());
        assert!(c.take_out().is_empty(), "nothing produced yet");
        tx.send("hello").unwrap();
        assert_eq!(c.take_out(), b"5\r\nhello\r\n");
        tx.finish();
        assert_eq!(c.take_out(), b"0\r\n\r\n");
        assert!(!c.has_output());
        assert!(!c.wants_close(), "keep-alive survives a chunked body");
    }

    #[test]
    fn stream_body_on_http10_closes_to_delimit() {
        let mut c = H1Conn::default();
        let _ = drive(&mut c, b"GET / HTTP/1.0\r\nConnection: keep-alive\r\n\r\n").unwrap();
        let (tx, body) = Body::channel();
        c.respond(Response::new(StatusCode::OK).body(body));
        let head = String::from_utf8(c.take_out()).unwrap();
        assert!(head.contains("Connection: close\r\n"), "{head}");
        assert!(!head.contains("chunked"));
        assert!(!c.wants_close(), "not before the body is done");
        tx.send("raw").unwrap();
        assert_eq!(c.take_out(), b"raw");
        drop(tx);
        assert!(c.take_out().is_empty());
        assert!(c.wants_close());
    }

    fn lenient() -> H1Conn {
        let mut c = H1Conn::default();
        c.set_lenient(true);
        c
    }

    #[test]
    fn lenient_accepts_bare_lf_and_colonless_lines() {
        let mut c = lenient();
        let head = b"GET /x HTTP/1.1\nHost: a\nUser-Agent\nAccept: */*";
        let mut input = head.to_vec();
        input.extend_from_slice(b"\n\n");
        let req = drive(&mut c, &input).expect("parses");
        assert_eq!(req.path(), "/x");
        assert_eq!(req.headers().get("host"), Some("a"));
        assert_eq!(req.headers().get("user-agent"), Some(""));
        assert_eq!(req.headers().get("accept"), Some("*/*"));
        assert_eq!(req.raw_head(), Some(&head[..]));
    }

    #[test]
    fn lenient_mixed_endings_and_body() {
        let mut c = lenient();
        // CRLF lines ending in a bare-LF blank line, then a body.
        let req = drive(
            &mut c,
            b"POST / HTTP/1.1\r\nContent-Length: 3\r\n\nabcGET /next HTTP/1.1\n\r\n",
        )
        .expect("parses");
        assert_eq!(req.body(), b"abc");
        assert_eq!(
            req.raw_head(),
            Some(&b"POST / HTTP/1.1\r\nContent-Length: 3"[..])
        );
        c.respond(Response::new(StatusCode::OK));
        drain_all(&mut c);
        let next = c.poll_request().unwrap().expect("pipelined request");
        assert_eq!(next.path(), "/next");
    }

    #[test]
    fn lenient_byte_by_byte_matches() {
        let mut c = lenient();
        let input = b"GET / HTTP/1.1\nHost: a\n\n";
        let mut got = None;
        for &b in input.iter() {
            got = drive(&mut c, &[b]);
            if got.is_some() {
                break;
            }
        }
        assert_eq!(got.expect("parses").headers().get("host"), Some("a"));
    }

    #[test]
    fn lenient_still_rejects_bare_cr() {
        let mut c = lenient();
        c.feed(b"GET / HTTP/1.1\nHost: a\rX: y\n\n");
        assert!(c.poll_request().is_err());
    }

    #[test]
    fn strict_mode_has_no_raw_head_and_rejects_colonless() {
        let mut c = H1Conn::default();
        let req = drive(&mut c, b"GET / HTTP/1.1\r\nHost: a\r\n\r\n").unwrap();
        assert!(req.raw_head().is_none());
        let mut c = H1Conn::default();
        c.feed(b"GET / HTTP/1.1\r\nUser-Agent\r\n\r\n");
        assert!(c.poll_request().is_err());
    }

    #[test]
    fn raw_head_is_sent_verbatim_then_closes() {
        let mut c = H1Conn::default();
        let _ = drive(&mut c, b"GET / HTTP/1.1\r\nHost: a\r\n\r\n").unwrap();
        let head = b"HTTP/1.0 500 Internal Server Error\r\nHost: a\r\nNoColon\r\n\r\n";
        c.respond(
            Response::new(StatusCode::OK)
                .header("X-Ignored", "1")
                .with_raw_head(&head[..])
                .body("oops"),
        );
        let mut want = head.to_vec();
        want.extend_from_slice(b"oops");
        assert_eq!(drain_all(&mut c), want);
        assert!(c.wants_close());
    }

    #[test]
    fn raw_head_stream_body_is_close_delimited() {
        let mut c = H1Conn::default();
        let _ = drive(&mut c, b"GET / HTTP/1.1\r\nHost: a\r\n\r\n").unwrap();
        let (tx, body) = Body::channel();
        c.respond(
            Response::new(StatusCode::OK)
                .with_raw_head(&b"HTTP/1.1 200 OK\r\n\r\n"[..])
                .body(body),
        );
        assert_eq!(c.take_out(), b"HTTP/1.1 200 OK\r\n\r\n");
        tx.send("raw").unwrap();
        assert_eq!(c.take_out(), b"raw", "not chunked");
        assert!(!c.wants_close(), "not before the body is done");
        drop(tx);
        assert!(c.take_out().is_empty());
        assert!(c.wants_close());
    }

    #[test]
    fn aborted_stream_leaves_chunked_body_unterminated() {
        let mut c = H1Conn::default();
        let _ = drive(&mut c, b"GET / HTTP/1.1\r\n\r\n").unwrap();
        let (tx, body) = Body::channel();
        c.respond(Response::new(StatusCode::OK).body(body));
        let _ = c.take_out();
        tx.abort();
        assert!(c.take_out().is_empty());
        assert!(c.wants_close());
    }

    #[test]
    fn head_drops_stream_and_closes_sender() {
        let mut c = H1Conn::default();
        let _ = drive(&mut c, b"HEAD / HTTP/1.1\r\n\r\n").unwrap();
        let (tx, body) = Body::channel();
        c.respond(Response::new(StatusCode::OK).body(body));
        let head = String::from_utf8(c.take_out()).unwrap();
        assert!(head.ends_with("\r\n\r\n"));
        assert!(!c.has_output());
        assert!(tx.is_closed());
    }

    #[test]
    fn pipelined_request_waits_for_body_to_finish() {
        let mut c = H1Conn::default();
        c.feed(b"GET /a HTTP/1.1\r\n\r\nGET /b HTTP/1.1\r\n\r\n");
        let _ = c.poll_request().unwrap().unwrap();
        let (tx, body) = Body::channel();
        c.respond(Response::new(StatusCode::OK).body(body));
        assert!(
            c.poll_request().unwrap().is_none(),
            "must wait for /a's body"
        );
        let _ = c.take_out();
        tx.finish();
        let _ = c.take_out();
        let next = c.poll_request().unwrap().unwrap();
        assert_eq!(next.path(), "/b");
    }

    #[test]
    fn http_date_known_value() {
        // 784111777 = Sun, 06 Nov 1994 08:49:37 GMT
        assert_eq!(http_date(784_111_777), "Sun, 06 Nov 1994 08:49:37 GMT");
    }
}
