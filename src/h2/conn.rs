//! The sans-I/O HTTP/2 connection engine (server side, RFC 9113).
//!
//! Like [`H1Conn`](crate::proto::H1Conn) it owns no socket: feed it the
//! plaintext bytes that arrive on the (ALPN-negotiated `h2`) TLS connection,
//! drain requests as their streams complete, hand back responses, and write out
//! the serialized frames. Unlike HTTP/1, many requests are multiplexed over one
//! connection, so requests and responses carry a stream id.

use std::collections::BTreeMap;

use compcol::hpack::{
    DEFAULT_MAX_HEADER_LIST_SIZE, DEFAULT_TABLE_SIZE, HeaderField, HpackDecoder, HpackEncoder,
};

use super::frame::{self, CLIENT_PREFACE, FrameHeader, errcode, flag, ftype, settings};
#[cfg(any(
    test,
    all(
        unix,
        feature = "upgrade",
        any(feature = "rt-threadpool", feature = "rt-mio", feature = "rt-tokio")
    )
))]
use super::handover;
#[cfg(any(
    test,
    all(
        unix,
        feature = "upgrade",
        any(feature = "rt-threadpool", feature = "rt-mio", feature = "rt-tokio")
    )
))]
use crate::error::{Error, Result};
use crate::proto::{
    Avail, Body, Headers, Limits, Method, OutBody, Request, RequestHead, Response, StatusCode,
    Version, request_head,
};

const DEFAULT_WINDOW: i64 = 65_535;
const DEFAULT_MAX_FRAME: usize = 16_384;
/// The receive window we advertise per stream and bump the connection to.
const OUR_WINDOW: u32 = 1 << 20;
/// The largest frame we are willing to accept (also advertised).
const OUR_MAX_FRAME: usize = 1 << 20;
/// MAX_CONCURRENT_STREAMS we advertise and enforce on peer-initiated streams
/// (RFC 9113 §5.1.2). Must match the value sent in our initial SETTINGS.
const MAX_CONCURRENT_STREAMS: u32 = 128;
/// Hard cap on CONTINUATION frames per header block (CONTINUATION-flood guard,
/// CVE-2024-27316 class). Legitimate clients need only a handful.
const MAX_CONTINUATION_FRAMES: u32 = 16;
/// Largest HPACK dynamic table size we let the peer make us keep, regardless of
/// the (up to 2^32-1) value it advertises.
const MAX_HPACK_TABLE_SIZE: usize = 64 * 1024;
/// Rapid-reset (CVE-2023-44487) heuristic: only start scrutinizing the
/// reset:completed ratio once the peer has reset at least this many streams.
/// This is an early tripwire; the absolute cap below catches low-rate churn.
const RST_FLOOD_MIN: u64 = 100;
/// Rapid-reset absolute cap: a hard bound on the number of streams the peer may
/// abandon (reset or GOAWAY-orphaned) without a corresponding completed request,
/// independent of how many requests it interleaves. Every abandoned stream costs
/// us a full HPACK decode + per-stream allocation, so once this many streams have
/// been reset-before-response AND resets still outpace completions, the peer is
/// churning streams and we tear the connection down. Chosen well above any sane
/// concurrent-stream count (128) so legitimate clients never approach it.
const RST_ABSOLUTE_CAP: u64 = 500;
/// Control-frame flood cap: the maximum number of SETTINGS-ACK + PING-ACK
/// responses we will queue into `outbuf` within a single `received()` parse
/// pass. A peer that streams tiny SETTINGS/PING frames would otherwise force us
/// to queue one ACK/PONG each into an unbounded buffer; past this bound the peer
/// is flooding and we tear the connection down. A few hundred comfortably covers
/// legitimate settings/keep-alive traffic in one pass.
const MAX_CONTROL_ACKS_PER_PASS: u32 = 256;
/// The largest receive flow-control window value permitted (RFC 9113 §6.9.1).
const MAX_WINDOW: i64 = 0x7fff_ffff;

/// Per-stream state: request assembly on the recv side, response framing on the
/// send side.
struct Stream {
    // --- receive / request assembly ---
    header_block: Vec<u8>,
    assembling: bool,
    /// Set when the stream was accepted only to keep the HPACK decoder in sync
    /// (it exceeded MAX_CONCURRENT_STREAMS); it is RST_STREAM'd, never delivered.
    refused: bool,
    body: Vec<u8>,
    end_stream_recv: bool,
    delivered: bool,
    /// Whether the delivered request used the HEAD method (response must carry
    /// the headers it would for GET, including Content-Length, but no body).
    is_head: bool,
    // --- send / response framing ---
    send_window: i64,
    out_headers: Vec<u8>,
    out_headers_sent: bool,
    /// The response body still to send (bytes or a file region streamed on
    /// demand), or `None` until a response is set.
    out_body: Option<OutBody>,
    out_end_stream: bool,
    responded: bool,
    done_sending: bool,
}

impl Stream {
    fn new(send_window: i64) -> Stream {
        Stream {
            header_block: Vec::new(),
            assembling: false,
            refused: false,
            body: Vec::new(),
            end_stream_recv: false,
            delivered: false,
            is_head: false,
            send_window,
            out_headers: Vec::new(),
            out_headers_sent: false,
            out_body: None,
            out_end_stream: false,
            responded: false,
            done_sending: false,
        }
    }

    fn has_body(&self) -> bool {
        self.out_body.as_ref().is_some_and(OutBody::has_body)
    }
}

/// A sans-I/O HTTP/2 server connection.
pub struct H2Conn {
    inbuf: Vec<u8>,
    outbuf: Vec<u8>,
    limits: Limits,
    server_name: Option<String>,

    hpack_dec: HpackDecoder,
    hpack_enc: HpackEncoder,

    preface_seen: bool,
    our_settings_sent: bool,
    /// Whether the peer has acknowledged our initial SETTINGS.
    our_settings_acked: bool,

    // What we advertised in our initial SETTINGS: the peer holds us to these,
    // so they travel with a handed-over connection instead of being re-read
    // from this build's constants.
    local_max_frame: usize,
    local_max_concurrent: u32,
    // Carried for handover only (receive windows are not enforced, and the
    // header-list bound is enforced from `limits`).
    local_initial_window: u32,
    local_max_header_list: u32,
    /// Connection-level receive window as the peer sees it (what it may still
    /// send before we credit more). Tracked for handover; not enforced.
    conn_recv_window: i64,

    // Peer settings that govern how we send.
    peer_initial_window: i64,
    peer_max_frame: usize,

    // Send-side flow control.
    conn_send_window: i64,

    // Header (de)assembly continuation target.
    continuation_stream: Option<u32>,
    // CONTINUATION frames seen for the header block currently being assembled.
    continuation_frames: u32,
    // Current HPACK encoder dynamic-table size (to skip redundant rebuilds).
    enc_table_size: usize,

    // Rapid-reset (CVE-2023-44487) accounting.
    peer_resets: u64,
    completed: u64,
    /// Total streams the peer has opened over the connection lifetime
    /// (monotonic; incremented once per new peer-initiated stream in `on_headers`).
    streams_opened: u64,
    /// Streams that were reset or orphaned (removed) before we delivered/answered
    /// them — the "reset-before-response" churn the absolute cap bounds.
    reset_before_response: u64,
    /// Control-frame ACK/PONG responses queued in the current `received()` pass
    /// (reset at the top of each pass; guarded by `MAX_CONTROL_ACKS_PER_PASS`).
    control_acks_this_pass: u32,

    streams: BTreeMap<u32, Stream>,
    last_peer_stream: u32,
    ready: std::collections::VecDeque<(u32, Request)>,
    /// Decoded request heads for streams whose body is still arriving (kept off
    /// `Stream` to avoid borrow conflicts inside the frame loop).
    pending_heads: BTreeMap<u32, RequestHead>,

    goaway_sent: bool,
    closed: bool,
}

impl H2Conn {
    /// Create a new HTTP/2 server engine.
    pub fn new(limits: Limits, server_name: Option<String>) -> H2Conn {
        H2Conn {
            inbuf: Vec::new(),
            outbuf: Vec::new(),
            limits,
            server_name,
            hpack_dec: HpackDecoder::with_limits(DEFAULT_TABLE_SIZE, decoded_list_cap(&limits)),
            hpack_enc: HpackEncoder::new(),
            preface_seen: false,
            our_settings_sent: false,
            our_settings_acked: false,
            local_max_frame: OUR_MAX_FRAME,
            local_max_concurrent: MAX_CONCURRENT_STREAMS,
            local_initial_window: OUR_WINDOW,
            local_max_header_list: u32::try_from(limits.max_header_bytes).unwrap_or(u32::MAX),
            conn_recv_window: DEFAULT_WINDOW,
            peer_initial_window: DEFAULT_WINDOW,
            peer_max_frame: DEFAULT_MAX_FRAME,
            conn_send_window: DEFAULT_WINDOW,
            continuation_stream: None,
            continuation_frames: 0,
            enc_table_size: DEFAULT_TABLE_SIZE,
            peer_resets: 0,
            completed: 0,
            streams_opened: 0,
            reset_before_response: 0,
            control_acks_this_pass: 0,
            streams: BTreeMap::new(),
            last_peer_stream: 0,
            ready: std::collections::VecDeque::new(),
            pending_heads: BTreeMap::new(),
            goaway_sent: false,
            closed: false,
        }
    }

    /// Drain and return all serialized frames queued so far, first framing any
    /// response body that is ready and fits the flow-control windows (such as
    /// new data from a stream body).
    pub fn take_out(&mut self) -> Vec<u8> {
        if !self.closed {
            self.pump_out();
        }
        std::mem::take(&mut self.outbuf)
    }

    /// Whether any response is streaming a body from a producer that has not
    /// finished: more output may appear without input from the peer.
    pub fn is_streaming(&self) -> bool {
        self.streams.values().any(|s| {
            s.out_headers_sent && s.out_body.as_ref().is_some_and(OutBody::is_pending_stream)
        })
    }

    /// Whether there are serialized frames waiting to be written. Body that is
    /// blocked on a closed flow-control window is not "output" yet — it resumes
    /// (via [`pump_out`](Self::pump_out)) when a WINDOW_UPDATE reopens the window.
    pub fn has_output(&self) -> bool {
        !self.outbuf.is_empty()
    }

    /// Whether the connection should close once output is flushed.
    pub fn wants_close(&self) -> bool {
        self.closed
    }

    /// Pop the next fully-received request, with its stream id.
    pub fn poll_request(&mut self) -> Option<(u32, Request)> {
        self.ready.pop_front()
    }

    /// Feed plaintext bytes, parsing frames and assembling requests.
    pub fn received(&mut self, data: &[u8]) {
        if self.closed {
            return;
        }
        self.inbuf.extend_from_slice(data);

        if !self.preface_seen {
            if self.inbuf.len() < CLIENT_PREFACE.len() {
                return;
            }
            if &self.inbuf[..CLIENT_PREFACE.len()] != CLIENT_PREFACE {
                self.conn_error(errcode::PROTOCOL_ERROR);
                return;
            }
            self.inbuf.drain(..CLIENT_PREFACE.len());
            self.preface_seen = true;
            self.send_initial_settings();
        }

        self.parse_frames();
        self.pump_out();
    }

    fn send_initial_settings(&mut self) {
        frame::write_settings(
            &mut self.outbuf,
            &[
                (settings::ENABLE_PUSH, 0),
                (settings::MAX_CONCURRENT_STREAMS, self.local_max_concurrent),
                (settings::INITIAL_WINDOW_SIZE, self.local_initial_window),
                (settings::MAX_FRAME_SIZE, self.local_max_frame as u32),
                // Advertise the decoded-header-list bound so conforming peers
                // never send a header list that expands past our limit. We also
                // enforce it after HPACK decode (an expansion bomb ignores this).
                (settings::MAX_HEADER_LIST_SIZE, self.local_max_header_list),
            ],
        );
        // Raise the connection-level receive window from the 65535 default.
        self.credit_conn(OUR_WINDOW - DEFAULT_WINDOW as u32);
        self.our_settings_sent = true;
    }

    /// Queue a connection-level WINDOW_UPDATE returning `n` octets of receive
    /// window to the peer, keeping `conn_recv_window` in step.
    fn credit_conn(&mut self, n: u32) {
        frame::write_window_update(&mut self.outbuf, 0, n);
        self.conn_recv_window += i64::from(n);
    }

    fn parse_frames(&mut self) {
        // Per-pass control-ack flood accounting is reset for each parse pass.
        self.control_acks_this_pass = 0;
        while !self.closed && self.inbuf.len() >= 9 {
            let header = FrameHeader::parse(&self.inbuf[..9]);
            if header.length > self.local_max_frame {
                self.conn_error(errcode::FRAME_SIZE_ERROR);
                return;
            }
            if self.inbuf.len() < 9 + header.length {
                return; // wait for the full frame
            }
            let payload = self.inbuf[9..9 + header.length].to_vec();
            self.inbuf.drain(..9 + header.length);

            // A CONTINUATION must immediately follow its HEADERS on the same stream.
            if let Some(cs) = self.continuation_stream
                && (header.ftype != ftype::CONTINUATION || header.stream_id != cs)
            {
                self.conn_error(errcode::PROTOCOL_ERROR);
                return;
            }

            match header.ftype {
                ftype::SETTINGS => self.on_settings(&header, &payload),
                ftype::WINDOW_UPDATE => self.on_window_update(&header, &payload),
                ftype::PING => self.on_ping(&header, &payload),
                ftype::HEADERS => self.on_headers(&header, &payload),
                ftype::CONTINUATION => self.on_continuation(&header, &payload),
                ftype::DATA => self.on_data(&header, &payload),
                ftype::RST_STREAM => {
                    if let Some(s) = self.streams.remove(&header.stream_id) {
                        self.pending_heads.remove(&header.stream_id);
                        self.peer_resets += 1;
                        // A stream reset before we ever delivered/answered it is
                        // pure churn: we did a full HPACK decode + allocation for
                        // work the peer threw away. Count it toward the absolute
                        // cap below.
                        if !s.delivered {
                            self.reset_before_response += 1;
                        }
                        // Rapid Reset (CVE-2023-44487): a peer that opens streams
                        // and immediately resets them does cheap-for-it,
                        // expensive-for-us work.
                        //
                        // Early tripwire: once resets dominate completed requests
                        // (and there are enough of them to be meaningful), close.
                        // This catches high-rate bursts quickly.
                        if self.peer_resets > RST_FLOOD_MIN && self.peer_resets > 2 * self.completed
                        {
                            self.conn_error(errcode::ENHANCE_YOUR_CALM);
                            return;
                        }
                        // Absolute cap: the ratio above scales the allowed reset
                        // budget with `completed`, so a peer that interleaves a
                        // trickle of real requests (or uses "complete-then-reset")
                        // can churn streams unboundedly without ever tripping it.
                        // Independently bound total reset-before-response churn: if
                        // it crosses a fixed hard cap while still outpacing
                        // completions, the peer is abusing the connection.
                        if self.reset_before_response > RST_ABSOLUTE_CAP
                            && self.reset_before_response > self.completed
                        {
                            self.conn_error(errcode::ENHANCE_YOUR_CALM);
                            return;
                        }
                    }
                }
                ftype::GOAWAY => {
                    // Peer is shutting down; finish in-flight work, then close.
                    self.closed = true;
                }
                // PRIORITY, PUSH_PROMISE (server never receives), and unknown
                // types are ignored per RFC 9113 §4.1 / §5.5.
                _ => {}
            }
        }
    }

    fn on_settings(&mut self, header: &FrameHeader, payload: &[u8]) {
        if header.has(flag::ACK) {
            // We send exactly one SETTINGS frame, so any ACK acknowledges it.
            if self.our_settings_sent {
                self.our_settings_acked = true;
            }
            return;
        }
        let Some(params) = frame::parse_settings(payload) else {
            self.conn_error(errcode::FRAME_SIZE_ERROR);
            return;
        };
        for (id, value) in params {
            match id {
                settings::INITIAL_WINDOW_SIZE => {
                    if value > 0x7fff_ffff {
                        self.conn_error(errcode::FLOW_CONTROL_ERROR);
                        return;
                    }
                    let delta = value as i64 - self.peer_initial_window;
                    self.peer_initial_window = value as i64;
                    // Applying the delta must not push any stream's send window
                    // past 2^31-1. Unlike WINDOW_UPDATE this is a CONNECTION-level
                    // FLOW_CONTROL_ERROR (RFC 9113 §6.9.2).
                    let mut overflow = false;
                    for s in self.streams.values_mut() {
                        s.send_window += delta;
                        if s.send_window > MAX_WINDOW {
                            overflow = true;
                        }
                    }
                    if overflow {
                        self.conn_error(errcode::FLOW_CONTROL_ERROR);
                        return;
                    }
                }
                settings::MAX_FRAME_SIZE => {
                    self.peer_max_frame = (value as usize).clamp(DEFAULT_MAX_FRAME, OUR_MAX_FRAME);
                }
                settings::HEADER_TABLE_SIZE => {
                    // Bound our encoder's dynamic table to what the peer allows,
                    // but clamp the (up to 2^32-1) value to a sane maximum and
                    // skip the rebuild when the size is unchanged.
                    let want = (value as usize).min(MAX_HPACK_TABLE_SIZE);
                    if want != self.enc_table_size {
                        self.enc_table_size = want;
                        self.hpack_enc = HpackEncoder::with_max_table_size(want);
                    }
                }
                _ => {}
            }
        }
        frame::write_settings_ack(&mut self.outbuf);
        self.note_control_ack();
    }

    fn on_window_update(&mut self, header: &FrameHeader, payload: &[u8]) {
        if payload.len() != 4 {
            self.conn_error(errcode::FRAME_SIZE_ERROR);
            return;
        }
        let inc = (u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]])
            & 0x7fff_ffff) as i64;
        if inc == 0 {
            self.conn_error(errcode::PROTOCOL_ERROR);
            return;
        }
        if header.stream_id == 0 {
            self.conn_send_window += inc;
            // A window that overflows 2^31-1 is a connection-level
            // FLOW_CONTROL_ERROR (RFC 9113 §6.9.1).
            if self.conn_send_window > MAX_WINDOW {
                self.conn_error(errcode::FLOW_CONTROL_ERROR);
            }
        } else if let Some(s) = self.streams.get_mut(&header.stream_id) {
            s.send_window += inc;
            // Overflow on a stream window is a stream-level FLOW_CONTROL_ERROR.
            if s.send_window > MAX_WINDOW {
                frame::write_rst_stream(
                    &mut self.outbuf,
                    header.stream_id,
                    errcode::FLOW_CONTROL_ERROR,
                );
                self.streams.remove(&header.stream_id);
                self.pending_heads.remove(&header.stream_id);
            }
        }
    }

    fn on_ping(&mut self, header: &FrameHeader, payload: &[u8]) {
        if header.has(flag::ACK) || payload.len() != 8 {
            return;
        }
        frame::write_frame(&mut self.outbuf, ftype::PING, flag::ACK, 0, payload);
        self.note_control_ack();
    }

    /// Account for one control-frame ACK/PONG queued into `outbuf` this parse
    /// pass. A peer flooding tiny SETTINGS/PING frames would otherwise force us to
    /// queue an unbounded number of ACKs in a single `received()` call; past the
    /// per-pass cap the peer is flooding and we tear the connection down
    /// (control-frame-flood guard, RFC 9113 §5.5 / CVE-2019-9512/9515 class).
    fn note_control_ack(&mut self) {
        self.control_acks_this_pass += 1;
        if self.control_acks_this_pass > MAX_CONTROL_ACKS_PER_PASS {
            self.conn_error(errcode::ENHANCE_YOUR_CALM);
        }
    }

    fn on_headers(&mut self, header: &FrameHeader, payload: &[u8]) {
        let sid = header.stream_id;
        if sid == 0 || sid.is_multiple_of(2) {
            self.conn_error(errcode::PROTOCOL_ERROR);
            return;
        }
        // Strip optional padding, then an optional 5-byte priority prefix.
        let Some(mut block) = frame::strip_padding(payload, header.has(flag::PADDED)) else {
            self.conn_error(errcode::PROTOCOL_ERROR);
            return;
        };
        if header.has(flag::PRIORITY) {
            if block.len() < 5 {
                self.conn_error(errcode::PROTOCOL_ERROR);
                return;
            }
            block = &block[5..];
        }

        // HEADERS arriving on a stream that already received END_STREAM
        // (half-closed(remote)) or was already delivered is a violation
        // (RFC 9113 §5.1): trailers may not follow END_STREAM, and a delivered
        // stream must not reopen. Reset it rather than appending to its
        // header_block (which would grow unbounded and could re-trigger a
        // decode). STREAM_CLOSED is error code 0x5 (RFC 9113 §7); there is no
        // named constant for it in `frame::errcode`, which we may not modify.
        const STREAM_CLOSED: u32 = 0x5;
        if let Some(s) = self.streams.get(&sid)
            && (s.end_stream_recv || s.delivered)
        {
            frame::write_rst_stream(&mut self.outbuf, sid, STREAM_CLOSED);
            if self.streams.remove(&sid).is_some_and(|s| !s.delivered) {
                self.reset_before_response += 1;
            }
            self.pending_heads.remove(&sid);
            return;
        }

        if !self.streams.contains_key(&sid) {
            if sid <= self.last_peer_stream {
                self.conn_error(errcode::PROTOCOL_ERROR);
                return;
            }
            self.last_peer_stream = sid;
            // Monotonic count of peer-initiated streams over the connection's
            // lifetime (rapid-reset absolute-cap accounting).
            self.streams_opened += 1;
            // Enforce MAX_CONCURRENT_STREAMS (RFC 9113 §5.1.2). We still accept
            // the stream so its header block can be fed to the HPACK decoder
            // (skipping it would desync the connection's compression state), but
            // mark it `refused`: it is RST_STREAM'd and never delivered.
            let over_cap = self.streams.len() as u32 >= self.local_max_concurrent;
            let w = self.peer_initial_window;
            let mut stream = Stream::new(w);
            stream.refused = over_cap;
            self.streams.insert(sid, stream);
        }

        // A HEADERS frame always begins a new header block, so reset the
        // per-block CONTINUATION counter here.
        self.continuation_frames = 0;

        let end_stream = header.has(flag::END_STREAM);
        let end_headers = header.has(flag::END_HEADERS);
        let too_big = {
            let s = self.streams.get_mut(&sid).unwrap();
            s.header_block.extend_from_slice(block);
            s.assembling = true;
            if end_stream {
                s.end_stream_recv = true;
            }
            s.header_block.len() > self.limits.max_header_bytes
        };
        // Header-bomb guard (CVE-2024-27316 class): HPACK only runs at
        // END_HEADERS, so bound the accumulated block before then.
        if too_big {
            self.conn_error(errcode::ENHANCE_YOUR_CALM);
            return;
        }
        if end_headers {
            self.finish_headers(sid);
        } else {
            self.continuation_stream = Some(sid);
        }
    }

    fn on_continuation(&mut self, header: &FrameHeader, payload: &[u8]) {
        let sid = header.stream_id;
        // CONTINUATION-flood guard (CVE-2024-27316 class): cap how many
        // CONTINUATION frames a single header block may span.
        self.continuation_frames += 1;
        if self.continuation_frames > MAX_CONTINUATION_FRAMES {
            self.conn_error(errcode::ENHANCE_YOUR_CALM);
            return;
        }
        let limit = self.limits.max_header_bytes;
        let too_big = match self.streams.get_mut(&sid) {
            Some(s) if s.assembling => {
                s.header_block.extend_from_slice(payload);
                s.header_block.len() > limit
            }
            // Unknown stream, or a CONTINUATION not preceded by an open HEADERS.
            _ => {
                self.conn_error(errcode::PROTOCOL_ERROR);
                return;
            }
        };
        if too_big {
            self.conn_error(errcode::ENHANCE_YOUR_CALM);
            return;
        }
        if header.has(flag::END_HEADERS) {
            self.continuation_stream = None;
            self.finish_headers(sid);
        }
    }

    /// Decode an assembled header block (HPACK must stay in sync, so this runs
    /// for every completed block) and either deliver the request or, if it
    /// carries a body, leave the stream open for DATA.
    fn finish_headers(&mut self, sid: u32) {
        let block = {
            let s = self.streams.get_mut(&sid).unwrap();
            s.assembling = false;
            std::mem::take(&mut s.header_block)
        };
        let fields = match self.hpack_dec.decode(&block) {
            Ok(f) => f,
            Err(_) => {
                self.conn_error(errcode::COMPRESSION_ERROR);
                return;
            }
        };

        // Decoded-header-list bound (HPACK expansion-bomb guard): the compressed
        // block was capped by `max_header_bytes`, but HPACK can expand a tiny
        // block (e.g. repeated dynamic-table references) into a huge field list.
        // Size the DECODED list using the RFC 9113 §6.5.2 accounting (name + value
        // + 32 bytes of per-field overhead) and reject if it exceeds our limit,
        // WITHOUT building a request. HPACK has already stayed in sync (we decoded
        // the whole block), so a per-stream RST_STREAM suffices.
        let list_size: usize = fields
            .iter()
            .map(|f| f.name.len() + f.value.len() + 32)
            .sum();
        if list_size > self.limits.max_header_bytes {
            frame::write_rst_stream(&mut self.outbuf, sid, errcode::ENHANCE_YOUR_CALM);
            if self.streams.remove(&sid).is_some_and(|s| !s.delivered) {
                self.reset_before_response += 1;
            }
            self.pending_heads.remove(&sid);
            return;
        }

        // Over the concurrency cap: the block has now been decoded (HPACK stays
        // in sync), so refuse the stream without delivering it.
        if self.streams.get(&sid).is_some_and(|s| s.refused) {
            frame::write_rst_stream(&mut self.outbuf, sid, errcode::REFUSED_STREAM);
            self.streams.remove(&sid);
            self.pending_heads.remove(&sid);
            return;
        }

        let end_stream = self
            .streams
            .get(&sid)
            .map(|s| s.end_stream_recv)
            .unwrap_or(false);
        let head = request_head(
            fields
                .iter()
                .map(|f| (f.name.as_slice(), f.value.as_slice())),
        );
        match head {
            Ok(parts) => {
                if end_stream {
                    self.deliver(sid, parts, Vec::new());
                } else {
                    // Body to follow; hold the head until END_STREAM on DATA.
                    self.pending_heads.insert(sid, parts);
                }
            }
            Err(()) => {
                // Malformed request → reset just this stream.
                frame::write_rst_stream(&mut self.outbuf, sid, errcode::PROTOCOL_ERROR);
                self.streams.remove(&sid);
                self.pending_heads.remove(&sid);
            }
        }
    }

    fn on_data(&mut self, header: &FrameHeader, payload: &[u8]) {
        let sid = header.stream_id;
        // DATA on stream 0, or on a stream the peer never opened (idle; we
        // initiate none), is a connection error (RFC 9113 §6.1, §5.1).
        if sid == 0 || sid.is_multiple_of(2) || sid > self.last_peer_stream {
            self.conn_error(errcode::PROTOCOL_ERROR);
            return;
        }
        let Some(content) = frame::strip_padding(payload, header.has(flag::PADDED)) else {
            self.conn_error(errcode::PROTOCOL_ERROR);
            return;
        };
        // Whole DATA frame (including padding) counts against flow control.
        let counted = payload.len() as u32;
        self.conn_recv_window -= i64::from(counted);

        // DATA on a stream that already received END_STREAM (half-closed(remote))
        // or was already delivered is a protocol violation (RFC 9113 §5.1): the
        // peer must not send more DATA. Do NOT buffer it or refund flow-control
        // credit (that would let a peer keep a delivered stream alive and grow
        // `body` unbounded). Reset the stream with STREAM_CLOSED and drop it.
        // Connection-level credit for the octets is still returned below so
        // connection flow control stays consistent.
        //
        // STREAM_CLOSED is error code 0x5 (RFC 9113 §7); there is no named
        // constant for it in `frame::errcode`, which we may not modify here.
        const STREAM_CLOSED: u32 = 0x5;
        if let Some(s) = self.streams.get(&sid)
            && (s.end_stream_recv || s.delivered)
        {
            frame::write_rst_stream(&mut self.outbuf, sid, STREAM_CLOSED);
            if self.streams.remove(&sid).is_some_and(|s| !s.delivered) {
                self.reset_before_response += 1;
            }
            self.pending_heads.remove(&sid);
            if counted > 0 {
                self.credit_conn(counted);
            }
            return;
        }

        let over_limit = match self.streams.get_mut(&sid) {
            Some(s) => {
                s.body.extend_from_slice(content);
                if header.has(flag::END_STREAM) {
                    s.end_stream_recv = true;
                }
                s.body.len() > self.limits.max_body_bytes
            }
            // A stream we no longer hold (answered, reset or refused — the
            // peer may not have seen that yet): discard the data, but return
            // its octets to the connection window, or such frames would drain
            // it for good and stall every other stream (RFC 9113 §6.9). No
            // stream-level WINDOW_UPDATE: the stream is closed, and crediting
            // only what the peer already spent gives it nothing for free.
            None => {
                if counted > 0 {
                    self.credit_conn(counted);
                }
                return;
            }
        };

        if over_limit {
            frame::write_rst_stream(&mut self.outbuf, sid, errcode::ENHANCE_YOUR_CALM);
            self.streams.remove(&sid);
            self.pending_heads.remove(&sid);
            // Return the octets to the connection window only (the stream is
            // gone) so connection-level flow control stays consistent.
            if counted > 0 {
                self.credit_conn(counted);
            }
            return;
        }

        // The stream accepted the data; replenish both windows now (we buffer
        // immediately, so the credit can be returned).
        if counted > 0 {
            self.credit_conn(counted);
            frame::write_window_update(&mut self.outbuf, sid, counted);
        }

        if header.has(flag::END_STREAM)
            && let Some(parts) = self.pending_heads.remove(&sid)
        {
            let body = std::mem::take(&mut self.streams.get_mut(&sid).unwrap().body);
            self.deliver(sid, parts, body);
        }
    }

    fn deliver(&mut self, sid: u32, head: RequestHead, body: Vec<u8>) {
        let is_head = head.method == Method::Head;
        if let Some(s) = self.streams.get_mut(&sid) {
            s.delivered = true;
            s.is_head = is_head;
        }
        self.completed += 1;
        let req = Request::new(head.method, head.target, Version::Http2, head.headers, body);
        self.ready.push_back((sid, req));
        // The ready queue can only outgrow the concurrency cap if the
        // application is not draining it; refuse to buffer without bound.
        if self.ready.len() > self.local_max_concurrent as usize {
            self.conn_error(errcode::ENHANCE_YOUR_CALM);
        }
    }

    /// Serialize a response for `sid`: a HEADERS frame followed by flow-control
    /// limited DATA frames.
    pub fn respond(&mut self, sid: u32, resp: Response) {
        let Some(s0) = self.streams.get(&sid) else {
            return; // stream was reset/closed
        };
        let is_head = s0.is_head;
        let (status, mut headers, body) = resp.into_parts();
        // A HEAD response carries the same headers a GET would — including the
        // entity Content-Length — but no body. Report the length, then drop it
        // so the file is never streamed in answer to a HEAD. A 1xx/204/304
        // never has a body. A stream's length is unknown, so a handler's own
        // Content-Length can't be trusted for it.
        if body.is_stream() {
            headers.remove("content-length");
        }
        let body = if is_head || status.is_bodyless() {
            if is_head && !status.is_bodyless() && !body.is_stream() {
                headers.set_if_absent("content-length", body.len_u64().to_string());
            }
            Body::empty()
        } else {
            body
        };
        let fields = response_fields(status, &headers, self.server_name.as_deref());
        let encoded = self.hpack_enc.encode(&fields);

        {
            let s = self.streams.get_mut(&sid).unwrap();
            s.out_headers = encoded;
            s.out_body = Some(OutBody::from_body(body));
            s.out_end_stream = true;
            s.responded = true;
        }
        self.emit_headers(sid);
        self.pump_out();
    }

    fn emit_headers(&mut self, sid: u32) {
        let (encoded, has_body) = {
            let s = self.streams.get_mut(&sid).unwrap();
            if s.out_headers_sent {
                return;
            }
            s.out_headers_sent = true;
            (std::mem::take(&mut s.out_headers), s.has_body())
        };

        let max = self.peer_max_frame.max(1);
        let end_stream = !has_body;
        let mut chunks = encoded.chunks(max).peekable();
        // A header block that happens to be empty still needs one HEADERS frame.
        if chunks.peek().is_none() {
            let flags = flag::END_HEADERS | if end_stream { flag::END_STREAM } else { 0 };
            frame::write_frame(&mut self.outbuf, ftype::HEADERS, flags, sid, &[]);
            return;
        }
        let mut first = true;
        while let Some(chunk) = chunks.next() {
            let last = chunks.peek().is_none();
            let (ty, mut flags) = if first {
                (ftype::HEADERS, 0u8)
            } else {
                (ftype::CONTINUATION, 0u8)
            };
            if last {
                flags |= flag::END_HEADERS;
                if first && end_stream {
                    flags |= flag::END_STREAM;
                }
            }
            frame::write_frame(&mut self.outbuf, ty, flags, sid, chunk);
            first = false;
        }
    }

    /// Emit as much pending response body as the connection and per-stream
    /// send windows allow.
    pub fn pump_out(&mut self) {
        let mut finished = Vec::new();
        // Streams whose body read failed mid-stream (or whose producer
        // aborted): reset rather than send a truncated, mis-framed body.
        let mut reset = Vec::new();
        let sids: Vec<u32> = self.streams.keys().copied().collect();
        for sid in sids {
            while let Some(s) = self.streams.get_mut(&sid) {
                if !s.out_headers_sent || s.done_sending {
                    break;
                }
                let Some(body) = s.out_body.as_mut() else {
                    break;
                };
                match body.poll_avail() {
                    Avail::End => {
                        // A sized body's END_STREAM rode on its HEADERS (empty
                        // body) or last DATA frame; a stream learns its end only
                        // now, so close it with an empty DATA frame.
                        if body.is_stream() {
                            frame::write_frame(
                                &mut self.outbuf,
                                ftype::DATA,
                                flag::END_STREAM,
                                sid,
                                &[],
                            );
                        }
                        s.done_sending = true;
                        finished.push(sid);
                        break;
                    }
                    Avail::Pending => break,
                    Avail::Failed => {
                        reset.push(sid);
                        break;
                    }
                    Avail::Data(avail) => {
                        let budget = self
                            .conn_send_window
                            .min(s.send_window)
                            .min(self.peer_max_frame as i64);
                        if budget <= 0 {
                            break;
                        }
                        // The chunk is bounded by the available send window (and
                        // max frame), so a file body is read in window-sized
                        // pieces — the whole file is never pulled into memory.
                        let n = avail.min(budget as u64) as usize;
                        let end = s.out_end_stream && body.is_last(n as u64);
                        let Ok(payload) = body.take_chunk(n) else {
                            reset.push(sid);
                            break;
                        };
                        self.conn_send_window -= n as i64;
                        s.send_window -= n as i64;
                        let flags = if end { flag::END_STREAM } else { 0 };
                        frame::write_frame(&mut self.outbuf, ftype::DATA, flags, sid, &payload);
                        if end {
                            s.done_sending = true;
                            finished.push(sid);
                            break;
                        }
                    }
                }
            }
        }
        // Drop streams whose response is fully written.
        for sid in finished {
            self.streams.remove(&sid);
            self.pending_heads.remove(&sid);
        }
        // Abort streams whose body could not be produced.
        for sid in reset {
            frame::write_rst_stream(&mut self.outbuf, sid, errcode::INTERNAL_ERROR);
            self.streams.remove(&sid);
            self.pending_heads.remove(&sid);
        }
    }

    fn conn_error(&mut self, code: u32) {
        if !self.goaway_sent {
            frame::write_goaway(&mut self.outbuf, self.last_peer_stream, code);
            self.goaway_sent = true;
        }
        self.closed = true;
    }
}

/// Handover blob field tags (see [`handover`](super::handover) for the
/// container). Every v1 field is required; tags added later within v1 must set
/// [`CRITICAL`](super::handover::CRITICAL) if ignoring them would change what
/// goes on the wire.
#[cfg(any(
    test,
    all(
        unix,
        feature = "upgrade",
        any(feature = "rt-threadpool", feature = "rt-mio", feature = "rt-tokio")
    )
))]
mod tag {
    pub const HPACK_ENC: u16 = 1;
    pub const HPACK_DEC: u16 = 2;
    pub const PEER_INITIAL_WINDOW: u16 = 3;
    pub const PEER_MAX_FRAME: u16 = 4;
    pub const ENC_TABLE_SIZE: u16 = 5;
    pub const CONN_SEND_WINDOW: u16 = 6;
    pub const CONN_RECV_WINDOW: u16 = 7;
    pub const LAST_PEER_STREAM: u16 = 8;
    pub const LOCAL_INITIAL_WINDOW: u16 = 9;
    pub const LOCAL_MAX_FRAME: u16 = 10;
    pub const LOCAL_MAX_CONCURRENT: u16 = 11;
    pub const LOCAL_MAX_HEADER_LIST: u16 = 12;
    pub const PEER_RESETS: u16 = 13;
    pub const COMPLETED: u16 = 14;
    pub const STREAMS_OPENED: u16 = 15;
    pub const RESET_BEFORE_RESPONSE: u16 = 16;

    pub const ALL: &[u16] = &[
        HPACK_ENC,
        HPACK_DEC,
        PEER_INITIAL_WINDOW,
        PEER_MAX_FRAME,
        ENC_TABLE_SIZE,
        CONN_SEND_WINDOW,
        CONN_RECV_WINDOW,
        LAST_PEER_STREAM,
        LOCAL_INITIAL_WINDOW,
        LOCAL_MAX_FRAME,
        LOCAL_MAX_CONCURRENT,
        LOCAL_MAX_HEADER_LIST,
        PEER_RESETS,
        COMPLETED,
        STREAMS_OPENED,
        RESET_BEFORE_RESPONSE,
    ];
}

/// Live handover (seamless binary upgrade): move an idle connection to another
/// process with its exact protocol state, so the peer notices nothing.
///
/// Only connection-level state crosses: a handover happens at a quiescent
/// point (see [`is_quiescent`](H2Conn::is_quiescent)), where no stream exists.
/// That is enough for frames on closed streams to be treated as before: this
/// engine keeps no per-closed-stream records, it ignores WINDOW_UPDATE,
/// RST_STREAM and DATA for streams it does not hold, and rejects a HEADERS
/// that would reopen one via `last_peer_stream`, which is carried.
///
/// The rapid-reset counters (`peer_resets`, `completed`, `streams_opened`,
/// `reset_before_response`) are carried, so a handover never restores a
/// peer's abuse budget. The per-pass control-ACK counter and the CONTINUATION
/// counter are reset at the start of every parse pass / header block, so they
/// are meaningless between passes and are not carried.
///
/// Config-derived state (`Limits`, server name, the decoder's decoded-size cap)
/// comes from the importing process, not the blob. If the new configuration
/// lowers `max_header_bytes`, the peer still believes the advertised
/// MAX_HEADER_LIST_SIZE (carried for reference); the lower limit is enforced
/// anyway, exactly as an advisory setting allows.
#[cfg(any(
    test,
    all(
        unix,
        feature = "upgrade",
        any(feature = "rt-threadpool", feature = "rt-mio", feature = "rt-tokio")
    )
))]
impl H2Conn {
    /// Whether this connection is at a safe point to hand over.
    ///
    /// The rule: the connection is open (no GOAWAY sent or received, no
    /// connection error); the client preface was seen, our SETTINGS were sent
    /// and the peer acknowledged them; no stream exists in any state (so no
    /// request is being assembled, awaiting delivery, awaiting or streaming a
    /// response — `streams`, `ready` and `pending_heads` are all empty and no
    /// header block / CONTINUATION is in progress); no partial frame is
    /// buffered in `inbuf` (we refuse rather than carry it: `received()` parses
    /// every complete frame, so a non-empty `inbuf` means a frame is mid-flight
    /// and the connection is not idle); and `outbuf` is empty, so every frame we
    /// produced — including our ACK of the peer's SETTINGS and any PING ACK —
    /// has been taken by the caller.
    ///
    /// The caller must additionally have written everything it took to the
    /// socket and hold no unprocessed input of its own.
    pub(crate) fn is_quiescent(&self) -> bool {
        !self.closed
            && !self.goaway_sent
            && self.preface_seen
            && self.our_settings_sent
            && self.our_settings_acked
            && self.streams.is_empty()
            && self.ready.is_empty()
            && self.pending_heads.is_empty()
            && self.continuation_stream.is_none()
            && self.inbuf.is_empty()
            && self.outbuf.is_empty()
    }

    /// Serialize the connection's protocol state for
    /// [`import_state`](Self::import_state) in another process. Fails unless
    /// the connection [is quiescent](Self::is_quiescent); the caller should try
    /// again later (or fall back to draining the connection).
    ///
    /// The blob is versioned and self-checking; it holds both HPACK contexts,
    /// the peer's settings, what we advertised, both connection flow-control
    /// windows, the highest peer stream id, and the abuse counters. Once a blob
    /// is exported this connection must not be driven further (any frame it
    /// processes would fork the state); hand the socket over or drop it.
    pub(crate) fn export_state(&self) -> Result<Vec<u8>> {
        if !self.is_quiescent() {
            return Err(Error::Upgrade(
                "h2 connection is not quiescent; retry later".into(),
            ));
        }
        let u32_of = |v: usize| u32::try_from(v).map_err(|_| handover::bad("value out of range"));
        let mut w = handover::Writer::new();
        w.bytes(tag::HPACK_ENC, &self.hpack_enc.export_state())?;
        w.bytes(tag::HPACK_DEC, &self.hpack_dec.export_state())?;
        w.u32(
            tag::PEER_INITIAL_WINDOW,
            u32::try_from(self.peer_initial_window)
                .map_err(|_| handover::bad("peer initial window"))?,
        )?;
        w.u32(tag::PEER_MAX_FRAME, u32_of(self.peer_max_frame)?)?;
        w.u32(tag::ENC_TABLE_SIZE, u32_of(self.enc_table_size)?)?;
        w.i64(tag::CONN_SEND_WINDOW, self.conn_send_window)?;
        w.i64(tag::CONN_RECV_WINDOW, self.conn_recv_window)?;
        w.u32(tag::LAST_PEER_STREAM, self.last_peer_stream)?;
        w.u32(tag::LOCAL_INITIAL_WINDOW, self.local_initial_window)?;
        w.u32(tag::LOCAL_MAX_FRAME, u32_of(self.local_max_frame)?)?;
        w.u32(tag::LOCAL_MAX_CONCURRENT, self.local_max_concurrent)?;
        w.u32(tag::LOCAL_MAX_HEADER_LIST, self.local_max_header_list)?;
        w.u64(tag::PEER_RESETS, self.peer_resets)?;
        w.u64(tag::COMPLETED, self.completed)?;
        w.u64(tag::STREAMS_OPENED, self.streams_opened)?;
        w.u64(tag::RESET_BEFORE_RESPONSE, self.reset_before_response)?;
        w.finish()
    }

    /// Rebuild a connection from an [`export_state`](Self::export_state) blob.
    /// `limits` and `server_name` are this process's configuration, as for
    /// [`new`](Self::new). The result is quiescent and continues exactly where
    /// the exporter stopped: feed it the socket's next bytes with
    /// [`received`](Self::received).
    ///
    /// Any malformed, truncated, inconsistent or unknown-version blob is
    /// rejected with [`Error::Upgrade`] (never a panic, and no allocation
    /// beyond the blob's own size); the connection cannot be resumed then and
    /// its socket should be closed.
    pub(crate) fn import_state(
        blob: &[u8],
        limits: Limits,
        server_name: Option<String>,
    ) -> Result<H2Conn> {
        let f = handover::Fields::parse(blob, tag::ALL)?;
        let hpack = |e: compcol::Error| Error::Upgrade(format!("h2 handover state: hpack: {e}"));
        let hpack_enc = HpackEncoder::import_state(f.bytes(tag::HPACK_ENC)?).map_err(hpack)?;
        let hpack_dec =
            HpackDecoder::import_state(f.bytes(tag::HPACK_DEC)?, decoded_list_cap(&limits))
                .map_err(hpack)?;

        let window = |t: u16, min: i64| -> Result<i64> {
            let v = f.i64(t)?;
            if (min..=MAX_WINDOW).contains(&v) {
                Ok(v)
            } else {
                Err(handover::bad("flow-control window out of range"))
            }
        };
        let peer_initial_window = i64::from(f.u32(tag::PEER_INITIAL_WINDOW)?);
        if peer_initial_window > MAX_WINDOW {
            return Err(handover::bad("peer initial window out of range"));
        }
        // RFC 9113 §6.5.2 range; a newer exporter may have allowed larger
        // frames than this build sends, and sending smaller ones is always fine.
        let frame_range = DEFAULT_MAX_FRAME as u32..=0x00ff_ffff;
        let peer_max_frame = f.u32(tag::PEER_MAX_FRAME)?;
        if !frame_range.contains(&peer_max_frame) {
            return Err(handover::bad("peer max frame size out of range"));
        }
        let local_max_frame = f.u32(tag::LOCAL_MAX_FRAME)?;
        if !frame_range.contains(&local_max_frame) {
            return Err(handover::bad("local max frame size out of range"));
        }
        let local_initial_window = f.u32(tag::LOCAL_INITIAL_WINDOW)?;
        if i64::from(local_initial_window) > MAX_WINDOW {
            return Err(handover::bad("local initial window out of range"));
        }
        let local_max_concurrent = f.u32(tag::LOCAL_MAX_CONCURRENT)?;
        if local_max_concurrent == 0 {
            return Err(handover::bad("local max concurrent streams is zero"));
        }
        let last_peer_stream = f.u32(tag::LAST_PEER_STREAM)?;
        if last_peer_stream > 0x7fff_ffff
            || (last_peer_stream != 0 && last_peer_stream.is_multiple_of(2))
        {
            return Err(handover::bad("last peer stream id is invalid"));
        }

        let mut c = H2Conn::new(limits, server_name);
        c.hpack_enc = hpack_enc;
        c.hpack_dec = hpack_dec;
        c.preface_seen = true;
        c.our_settings_sent = true;
        c.our_settings_acked = true;
        c.peer_initial_window = peer_initial_window;
        c.peer_max_frame = (peer_max_frame as usize).min(OUR_MAX_FRAME);
        c.enc_table_size = f.u32(tag::ENC_TABLE_SIZE)? as usize;
        c.conn_send_window = window(tag::CONN_SEND_WINDOW, 0)?;
        // Not enforced, and a peer may overrun it; only bound it sanely.
        c.conn_recv_window = window(tag::CONN_RECV_WINDOW, -MAX_WINDOW - 1)?;
        c.last_peer_stream = last_peer_stream;
        c.local_initial_window = local_initial_window;
        c.local_max_frame = local_max_frame as usize;
        c.local_max_concurrent = local_max_concurrent;
        c.local_max_header_list = f.u32(tag::LOCAL_MAX_HEADER_LIST)?;
        c.peer_resets = f.u64(tag::PEER_RESETS)?;
        c.completed = f.u64(tag::COMPLETED)?;
        c.streams_opened = f.u64(tag::STREAMS_OPENED)?;
        c.reset_before_response = f.u64(tag::RESET_BEFORE_RESPONSE)?;
        debug_assert!(c.is_quiescent());
        Ok(c)
    }

    /// Switch an imported connection to another configuration, exactly as if
    /// it had been [imported](Self::import_state) with `limits` and
    /// `server_name`. Lets a blob be validated (decoded) before the importing
    /// server's configuration is at hand.
    #[cfg(all(
        unix,
        feature = "upgrade",
        any(feature = "rt-threadpool", feature = "rt-mio", feature = "rt-tokio")
    ))]
    pub(crate) fn adopt_config(&mut self, limits: Limits, server_name: Option<String>) {
        self.hpack_dec
            .set_max_header_list_size(decoded_list_cap(&limits));
        self.limits = limits;
        self.server_name = server_name;
    }
}

/// The decoded-size cap handed to the HPACK decoder. Kept well above our own
/// `max_header_bytes` check in `finish_headers`: a modest overrun is still
/// decoded in full (HPACK stays in sync) and reset per stream, while an
/// expansion bomb is cut off mid-decode and, since the table may then be out of
/// sync, fails the connection.
fn decoded_list_cap(limits: &Limits) -> usize {
    limits
        .max_header_bytes
        .saturating_mul(4)
        .max(DEFAULT_MAX_HEADER_LIST_SIZE)
}

/// Build the HPACK field list for a response from the shared response-header
/// rules (`:status` first, hop-by-hop dropped, `server` defaulted).
fn response_fields(
    status: StatusCode,
    headers: &Headers,
    server: Option<&str>,
) -> Vec<HeaderField> {
    crate::proto::response_fields(status, headers, server)
        .iter()
        .map(|(n, v)| HeaderField::new(n, v))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::Method;

    /// Walk a buffer of frames, returning the concatenated HEADERS blocks and
    /// DATA payloads for `want_stream`.
    fn collect(out: &[u8], want_stream: u32) -> (Vec<u8>, Vec<u8>) {
        let mut pos = 0;
        let (mut headers, mut data) = (Vec::new(), Vec::new());
        while pos + 9 <= out.len() {
            let h = FrameHeader::parse(&out[pos..pos + 9]);
            let body = &out[pos + 9..pos + 9 + h.length];
            if h.stream_id == want_stream {
                match h.ftype {
                    ftype::HEADERS | ftype::CONTINUATION => headers.extend_from_slice(body),
                    ftype::DATA => data.extend_from_slice(body),
                    _ => {}
                }
            }
            pos += 9 + h.length;
        }
        (headers, data)
    }

    fn client_request(
        enc: &mut HpackEncoder,
        sid: u32,
        fields: &[HeaderField],
        body: Option<&[u8]>,
    ) -> Vec<u8> {
        let mut buf = Vec::new();
        let block = enc.encode(fields);
        let end_stream = body.is_none();
        let flags = flag::END_HEADERS | if end_stream { flag::END_STREAM } else { 0 };
        frame::write_frame(&mut buf, ftype::HEADERS, flags, sid, &block);
        if let Some(b) = body {
            frame::write_frame(&mut buf, ftype::DATA, flag::END_STREAM, sid, b);
        }
        buf
    }

    #[test]
    fn get_request_and_response() {
        let mut c = H2Conn::new(Limits::default(), Some("httpsd".into()));
        let mut enc = HpackEncoder::new();

        let mut wire = Vec::new();
        wire.extend_from_slice(CLIENT_PREFACE);
        frame::write_settings(&mut wire, &[]);
        wire.extend_from_slice(&client_request(
            &mut enc,
            1,
            &[
                HeaderField::new(b":method", b"GET"),
                HeaderField::new(b":scheme", b"https"),
                HeaderField::new(b":authority", b"example.test"),
                HeaderField::new(b":path", b"/hi?x=1"),
            ],
            None,
        ));

        c.received(&wire);
        let (sid, req) = c.poll_request().expect("request delivered");
        assert_eq!(sid, 1);
        assert_eq!(req.method(), &Method::Get);
        assert_eq!(req.path(), "/hi");
        assert_eq!(req.query(), Some("x=1"));
        assert_eq!(req.host(), Some("example.test"));
        assert_eq!(req.version(), Version::Http2);

        c.respond(1, Response::text("hello h2"));
        let out = c.take_out();
        let (hblock, data) = collect(&out, 1);
        let fields = HpackDecoder::default()
            .decode(&hblock)
            .expect("decode resp headers");
        let status = fields
            .iter()
            .find(|f| f.name == b":status")
            .expect("status");
        assert_eq!(status.value, b"200");
        assert_eq!(data, b"hello h2");
    }

    /// Whether `out` holds a frame of type `ty` on `sid` with END_STREAM set.
    fn has_end_stream(out: &[u8], ty: u8, sid: u32) -> bool {
        let mut pos = 0;
        while pos + 9 <= out.len() {
            let h = FrameHeader::parse(&out[pos..pos + 9]);
            if h.ftype == ty && h.stream_id == sid && h.has(flag::END_STREAM) {
                return true;
            }
            pos += 9 + h.length;
        }
        false
    }

    #[test]
    fn stream_body_is_sent_as_data_then_end_stream() {
        let mut c = H2Conn::new(Limits::default(), None);
        let mut enc = HpackEncoder::new();
        let mut wire = Vec::new();
        wire.extend_from_slice(CLIENT_PREFACE);
        frame::write_settings(&mut wire, &[]);
        wire.extend_from_slice(&client_request(&mut enc, 1, &req_fields(b"/s"), None));
        c.received(&wire);
        let (sid, _) = c.poll_request().unwrap();

        let (tx, body) = Body::channel();
        c.respond(
            sid,
            Response::new(StatusCode::OK)
                .header("content-length", "999")
                .body(body),
        );
        let out = c.take_out();
        let (hblock, data) = collect(&out, 1);
        let fields = HpackDecoder::default().decode(&hblock).unwrap();
        assert!(
            !fields.iter().any(|f| f.name == b"content-length"),
            "a stream's length is unknown"
        );
        assert!(data.is_empty());
        assert!(!has_end_stream(&out, ftype::HEADERS, 1));
        assert!(c.is_streaming());

        tx.send("part one").unwrap();
        let out = c.take_out();
        assert_eq!(collect(&out, 1).1, b"part one");
        assert!(!has_end_stream(&out, ftype::DATA, 1));

        tx.finish();
        let out = c.take_out();
        assert!(has_end_stream(&out, ftype::DATA, 1));
        assert!(!c.is_streaming());
    }

    #[test]
    fn aborted_stream_body_resets_the_stream() {
        let mut c = H2Conn::new(Limits::default(), None);
        let mut enc = HpackEncoder::new();
        let mut wire = Vec::new();
        wire.extend_from_slice(CLIENT_PREFACE);
        frame::write_settings(&mut wire, &[]);
        wire.extend_from_slice(&client_request(&mut enc, 1, &req_fields(b"/s"), None));
        c.received(&wire);
        let (sid, _) = c.poll_request().unwrap();
        let (tx, body) = Body::channel();
        c.respond(sid, Response::new(StatusCode::OK).body(body));
        let _ = c.take_out();
        tx.abort();
        let out = c.take_out();
        assert_eq!(
            frame_code(&out, ftype::RST_STREAM, 1),
            Some(errcode::INTERNAL_ERROR)
        );
    }

    #[test]
    fn head_response_has_length_but_no_body() {
        let mut c = H2Conn::new(Limits::default(), Some("httpsd".into()));
        let mut enc = HpackEncoder::new();
        let mut wire = Vec::new();
        wire.extend_from_slice(CLIENT_PREFACE);
        frame::write_settings(&mut wire, &[]);
        wire.extend_from_slice(&client_request(
            &mut enc,
            1,
            &[
                HeaderField::new(b":method", b"HEAD"),
                HeaderField::new(b":scheme", b"https"),
                HeaderField::new(b":authority", b"a"),
                HeaderField::new(b":path", b"/file"),
            ],
            None,
        ));
        c.received(&wire);
        let (sid, req) = c.poll_request().expect("request");
        assert_eq!(req.method(), &Method::Head);

        // Respond as a handler would for the matching GET: a non-empty body.
        c.respond(sid, Response::text("the full body bytes"));
        let out = c.take_out();
        let (hblock, data) = collect(&out, 1);
        // No DATA frames at all for a HEAD response...
        assert!(data.is_empty(), "HEAD must not send a body");
        // ...but the entity Content-Length is still advertised.
        let fields = HpackDecoder::default().decode(&hblock).expect("decode");
        let clen = fields
            .iter()
            .find(|f| f.name == b"content-length")
            .expect("content-length present on HEAD");
        assert_eq!(clen.value, b"19"); // len("the full body bytes")
    }

    #[test]
    fn post_with_body_is_buffered() {
        let mut c = H2Conn::new(Limits::default(), None);
        let mut enc = HpackEncoder::new();
        let mut wire = Vec::new();
        wire.extend_from_slice(CLIENT_PREFACE);
        frame::write_settings(&mut wire, &[]);
        wire.extend_from_slice(&client_request(
            &mut enc,
            1,
            &[
                HeaderField::new(b":method", b"POST"),
                HeaderField::new(b":scheme", b"https"),
                HeaderField::new(b":authority", b"a"),
                HeaderField::new(b":path", b"/upload"),
            ],
            Some(b"payload-bytes"),
        ));
        c.received(&wire);
        let (_sid, req) = c.poll_request().expect("request");
        assert_eq!(req.method(), &Method::Post);
        assert_eq!(req.body(), b"payload-bytes");
    }

    #[test]
    fn bad_preface_closes() {
        let mut c = H2Conn::new(Limits::default(), None);
        c.received(b"NOT-A-PREFACE-AT-ALL-XXXX");
        assert!(c.wants_close());
    }

    /// Return the error code of the first frame of `ty` for `sid` (last 4 bytes
    /// of its payload), if any. Works for GOAWAY (sid 0) and RST_STREAM.
    fn frame_code(out: &[u8], ty: u8, sid: u32) -> Option<u32> {
        let mut pos = 0;
        while pos + 9 <= out.len() {
            let h = FrameHeader::parse(&out[pos..pos + 9]);
            let body = &out[pos + 9..pos + 9 + h.length];
            if h.ftype == ty && h.stream_id == sid && body.len() >= 4 {
                let n = body.len();
                return Some(u32::from_be_bytes([
                    body[n - 4],
                    body[n - 3],
                    body[n - 2],
                    body[n - 1],
                ]));
            }
            pos += 9 + h.length;
        }
        None
    }

    #[test]
    fn oversized_header_block_is_rejected() {
        let limits = Limits {
            max_header_bytes: 1024,
            max_body_bytes: 1 << 20,
        };
        let mut c = H2Conn::new(limits, None);
        let mut wire = Vec::new();
        wire.extend_from_slice(CLIENT_PREFACE);
        frame::write_settings(&mut wire, &[]);
        // A HEADERS frame without END_HEADERS whose block already exceeds the
        // limit: the cap must fire before HPACK ever runs.
        let big = vec![0u8; 2048];
        frame::write_frame(&mut wire, ftype::HEADERS, 0, 1, &big);
        c.received(&wire);
        assert!(c.wants_close());
        assert_eq!(
            frame_code(&c.take_out(), ftype::GOAWAY, 0),
            Some(errcode::ENHANCE_YOUR_CALM)
        );
    }

    #[test]
    fn continuation_flood_is_rejected() {
        let mut c = H2Conn::new(Limits::default(), None);
        let mut wire = Vec::new();
        wire.extend_from_slice(CLIENT_PREFACE);
        frame::write_settings(&mut wire, &[]);
        // Open a header block and never end it, flooding CONTINUATIONs.
        frame::write_frame(&mut wire, ftype::HEADERS, 0, 1, &[]);
        for _ in 0..(MAX_CONTINUATION_FRAMES + 1) {
            frame::write_frame(&mut wire, ftype::CONTINUATION, 0, 1, &[]);
        }
        c.received(&wire);
        assert!(c.wants_close());
        assert_eq!(
            frame_code(&c.take_out(), ftype::GOAWAY, 0),
            Some(errcode::ENHANCE_YOUR_CALM)
        );
    }

    #[test]
    fn concurrent_stream_cap_refuses_excess() {
        let mut c = H2Conn::new(Limits::default(), None);
        let mut enc = HpackEncoder::new();
        let mut wire = Vec::new();
        wire.extend_from_slice(CLIENT_PREFACE);
        frame::write_settings(&mut wire, &[]);
        let req_fields = |path: &'static [u8]| {
            vec![
                HeaderField::new(b":method", b"GET"),
                HeaderField::new(b":scheme", b"https"),
                HeaderField::new(b":authority", b"a"),
                HeaderField::new(b":path", path),
            ]
        };
        // Open exactly MAX_CONCURRENT_STREAMS streams; they stay open awaiting a
        // response, so they all count against the cap.
        for i in 0..MAX_CONCURRENT_STREAMS {
            let sid = 1 + 2 * i;
            wire.extend_from_slice(&client_request(&mut enc, sid, &req_fields(b"/"), None));
        }
        // One more must be refused without closing the connection.
        let extra = 1 + 2 * MAX_CONCURRENT_STREAMS;
        wire.extend_from_slice(&client_request(&mut enc, extra, &req_fields(b"/x"), None));
        c.received(&wire);

        assert!(!c.wants_close(), "stream cap must not kill the connection");
        let mut delivered = 0;
        while c.poll_request().is_some() {
            delivered += 1;
        }
        assert_eq!(delivered, MAX_CONCURRENT_STREAMS as usize);
        assert_eq!(
            frame_code(&c.take_out(), ftype::RST_STREAM, extra),
            Some(errcode::REFUSED_STREAM)
        );
    }

    #[test]
    fn file_body_streams_under_flow_control() {
        use std::io::Write;
        use std::sync::Arc;

        use crate::proto::Body;

        // A file body larger than the initial 65535-byte send window, so it can
        // only finish once the peer opens the window with WINDOW_UPDATEs — proof
        // we stream incrementally rather than dumping the whole file.
        let total = 200_000usize;
        let data: Vec<u8> = (0..total).map(|i| (i % 251) as u8).collect();
        let path = std::env::temp_dir().join(format!("httpsd-h2-stream-{}", std::process::id()));
        {
            let mut f = std::fs::File::create(&path).unwrap();
            f.write_all(&data).unwrap();
            f.sync_all().unwrap();
        }
        let file = Arc::new(std::fs::File::open(&path).unwrap());
        let _ = std::fs::remove_file(&path);

        let mut c = H2Conn::new(Limits::default(), None);
        let mut enc = HpackEncoder::new();
        let mut wire = Vec::new();
        wire.extend_from_slice(CLIENT_PREFACE);
        frame::write_settings(&mut wire, &[]);
        wire.extend_from_slice(&client_request(
            &mut enc,
            1,
            &[
                HeaderField::new(b":method", b"GET"),
                HeaderField::new(b":scheme", b"https"),
                HeaderField::new(b":authority", b"a"),
                HeaderField::new(b":path", b"/big"),
            ],
            None,
        ));
        c.received(&wire);
        let (sid, _req) = c.poll_request().expect("request");
        c.respond(
            sid,
            Response::new(StatusCode::OK).body(Body::file(file, 0, total as u64)),
        );

        // First burst is bounded by the initial connection/stream window.
        let mut body = Vec::new();
        let (_h, d) = collect(&c.take_out(), 1);
        body.extend_from_slice(&d);
        assert!(
            body.len() < total,
            "initial window must NOT let the whole file out: got {}",
            body.len()
        );

        // Open both windows generously and keep pumping until the body is done.
        for _ in 0..64 {
            if body.len() >= total {
                break;
            }
            let mut wu = Vec::new();
            frame::write_window_update(&mut wu, 0, 1 << 20);
            frame::write_window_update(&mut wu, 1, 1 << 20);
            c.received(&wu);
            let (_h, d) = collect(&c.take_out(), 1);
            body.extend_from_slice(&d);
        }
        assert_eq!(body.len(), total, "whole file must eventually stream out");
        assert_eq!(body, data, "streamed body must be byte-exact");
    }

    #[test]
    fn window_update_overflow_is_flow_control_error() {
        let mut c = H2Conn::new(Limits::default(), None);
        let mut wire = Vec::new();
        wire.extend_from_slice(CLIENT_PREFACE);
        frame::write_settings(&mut wire, &[]);
        // A connection-level WINDOW_UPDATE that pushes the window past 2^31-1.
        frame::write_window_update(&mut wire, 0, 0x7fff_ffff);
        c.received(&wire);
        assert!(c.wants_close());
        assert_eq!(
            frame_code(&c.take_out(), ftype::GOAWAY, 0),
            Some(errcode::FLOW_CONTROL_ERROR)
        );
    }

    /// STREAM_CLOSED is error code 0x5 (RFC 9113 §7); mirror the constant used in
    /// the non-test code (which cannot add it to `frame::errcode`).
    const STREAM_CLOSED: u32 = 0x5;

    fn req_fields(path: &'static [u8]) -> Vec<HeaderField> {
        vec![
            HeaderField::new(b":method", b"GET"),
            HeaderField::new(b":scheme", b"https"),
            HeaderField::new(b":authority", b"a"),
            HeaderField::new(b":path", path),
        ]
    }

    /// Finding 2: an HPACK expansion bomb (small compressed block that decodes to
    /// a header list exceeding `max_header_bytes`) is rejected with RST_STREAM,
    /// without a request ever being delivered, and without killing the connection.
    #[test]
    fn header_list_size_bomb_is_rejected() {
        let limits = Limits {
            max_header_bytes: 1024,
            max_body_bytes: 1 << 20,
        };
        let mut c = H2Conn::new(limits, None);
        let mut enc = HpackEncoder::new();
        let mut wire = Vec::new();
        wire.extend_from_slice(CLIENT_PREFACE);
        frame::write_settings(&mut wire, &[]);

        // Build a valid request whose DECODED header list far exceeds 1024 bytes
        // (each field also carries 32 bytes of accounting overhead) while the
        // compressed block stays small enough to pass the pre-decode block cap.
        let mut fields = req_fields(b"/");
        let big_value = vec![b'x'; 64];
        for _ in 0..64 {
            fields.push(HeaderField::new(b"x-pad", &big_value));
        }
        let block = enc.encode(&fields);
        assert!(
            block.len() <= 1024,
            "compressed block must be under the pre-decode cap for this test to exercise the post-decode check"
        );
        frame::write_frame(
            &mut wire,
            ftype::HEADERS,
            flag::END_HEADERS | flag::END_STREAM,
            1,
            &block,
        );
        c.received(&wire);

        assert!(
            !c.wants_close(),
            "header-list bomb must reset the stream, not kill the connection"
        );
        assert!(
            c.poll_request().is_none(),
            "no request must be delivered for an over-large header list"
        );
        assert_eq!(
            frame_code(&c.take_out(), ftype::RST_STREAM, 1),
            Some(errcode::ENHANCE_YOUR_CALM)
        );
    }

    /// Finding 3: DATA arriving after END_STREAM (half-closed(remote)) is reset
    /// with STREAM_CLOSED and not buffered.
    #[test]
    fn data_after_end_stream_is_stream_closed() {
        let mut c = H2Conn::new(Limits::default(), None);
        let mut enc = HpackEncoder::new();
        let mut wire = Vec::new();
        wire.extend_from_slice(CLIENT_PREFACE);
        frame::write_settings(&mut wire, &[]);
        // A complete GET (END_STREAM on HEADERS) — stream is half-closed(remote).
        wire.extend_from_slice(&client_request(&mut enc, 1, &req_fields(b"/"), None));
        // Then an illegal DATA frame on that same stream.
        frame::write_frame(&mut wire, ftype::DATA, flag::END_STREAM, 1, b"late-bytes");
        c.received(&wire);

        assert!(!c.wants_close(), "stray DATA must not kill the connection");
        // The request is still delivered (the DATA arrived after it completed).
        let (sid, _req) = c.poll_request().expect("request delivered");
        assert_eq!(sid, 1);
        assert_eq!(
            frame_code(&c.take_out(), ftype::RST_STREAM, 1),
            Some(STREAM_CLOSED)
        );
    }

    /// Sum of the WINDOW_UPDATE increments in `out` for `sid`.
    fn window_credit(out: &[u8], sid: u32) -> u64 {
        let mut pos = 0;
        let mut total = 0;
        while pos + 9 <= out.len() {
            let h = FrameHeader::parse(&out[pos..pos + 9]);
            if h.ftype == ftype::WINDOW_UPDATE && h.stream_id == sid {
                let p = &out[pos + 9..pos + 13];
                total += u64::from(u32::from_be_bytes([p[0], p[1], p[2], p[3]]) & 0x7fff_ffff);
            }
            pos += 9 + h.length;
        }
        total
    }

    /// DATA for a stream we no longer hold (here: reset by the peer while its
    /// upload was in flight) is dropped, but its octets go back to the
    /// connection window — never to the stream. Without that, such frames
    /// drain the connection window for good and stall every stream.
    #[test]
    fn data_on_a_closed_stream_credits_the_connection_window() {
        let mut c = H2Conn::new(Limits::default(), None);
        establish(&mut c, &[]);
        let mut enc = HpackEncoder::new();
        let block = enc.encode(&req_fields(b"/up"));
        let mut wire = Vec::new();
        frame::write_frame(&mut wire, ftype::HEADERS, flag::END_HEADERS, 1, &block);
        frame::write_rst_stream(&mut wire, 1, errcode::NO_ERROR);
        c.received(&wire);
        assert!(c.take_out().is_empty());
        let before = c.conn_recv_window;
        assert_eq!(before, i64::from(OUR_WINDOW));

        // More than a whole connection window of late DATA, padded too
        // (padding counts against flow control).
        let chunk = vec![0u8; 16_000];
        let mut padded = vec![10u8];
        padded.extend_from_slice(&[1u8; 100]);
        padded.extend_from_slice(&[0u8; 10]);
        let rounds = (OUR_WINDOW as usize / chunk.len()) + 4;
        let mut sent = 0u64;
        for _ in 0..rounds {
            let mut wire = Vec::new();
            frame::write_frame(&mut wire, ftype::DATA, 0, 1, &chunk);
            frame::write_frame(&mut wire, ftype::DATA, flag::PADDED, 1, &padded);
            sent += (chunk.len() + padded.len()) as u64;
            c.received(&wire);
            let out = c.take_out();
            assert_eq!(window_credit(&out, 1), 0, "no stream credit");
            assert_eq!(window_credit(&out, 0), (chunk.len() + padded.len()) as u64);
        }
        assert!(sent > u64::from(OUR_WINDOW));
        assert!(!c.wants_close());
        assert_eq!(c.conn_recv_window, before, "window fully restored");
        assert!(c.is_quiescent());
        // The exported accounting matches the wire.
        let blob = c.export_state().unwrap();
        let imported = H2Conn::import_state(&blob, Limits::default(), None).unwrap();
        assert_eq!(imported.conn_recv_window, before);

        // DATA on an idle stream (never opened) or stream 0 is a connection
        // error, not something to credit.
        for sid in [0, 2, 99] {
            let mut c = H2Conn::new(Limits::default(), None);
            establish(&mut c, &[]);
            let mut wire = Vec::new();
            frame::write_frame(&mut wire, ftype::DATA, 0, sid, b"x");
            c.received(&wire);
            assert!(c.wants_close(), "sid {sid}");
            assert_eq!(
                frame_code(&c.take_out(), ftype::GOAWAY, 0),
                Some(errcode::PROTOCOL_ERROR)
            );
        }
    }

    /// Finding 5: an INITIAL_WINDOW_SIZE delta that pushes an existing stream's
    /// send window past 2^31-1 is a connection-level FLOW_CONTROL_ERROR.
    #[test]
    fn initial_window_size_overflow_is_flow_control_error() {
        let mut c = H2Conn::new(Limits::default(), None);
        let mut enc = HpackEncoder::new();
        let mut wire = Vec::new();
        wire.extend_from_slice(CLIENT_PREFACE);
        frame::write_settings(&mut wire, &[]);
        // Open a stream awaiting a response (POST with body) so it stays in
        // `streams` with a send window that later SETTINGS can bump.
        wire.extend_from_slice(&client_request(
            &mut enc,
            1,
            &[
                HeaderField::new(b":method", b"POST"),
                HeaderField::new(b":scheme", b"https"),
                HeaderField::new(b":authority", b"a"),
                HeaderField::new(b":path", b"/u"),
            ],
            Some(b"x"),
        ));
        // Push the stream's send window above the initial baseline so that a
        // subsequent INITIAL_WINDOW_SIZE = 2^31-1 delta overflows it.
        frame::write_window_update(&mut wire, 1, 1000);
        c.received(&wire);
        // Drain the delivered request so the stream lingers awaiting a response.
        let _ = c.poll_request();
        assert!(!c.wants_close(), "setup must not close the connection");

        // Now send SETTINGS raising INITIAL_WINDOW_SIZE to the maximum; the delta
        // added to the stream's already-boosted window overflows 2^31-1.
        let mut wire2 = Vec::new();
        frame::write_settings(&mut wire2, &[(settings::INITIAL_WINDOW_SIZE, 0x7fff_ffff)]);
        c.received(&wire2);

        assert!(c.wants_close());
        assert_eq!(
            frame_code(&c.take_out(), ftype::GOAWAY, 0),
            Some(errcode::FLOW_CONTROL_ERROR)
        );
    }

    /// Finding 4: a flood of tiny PING frames in one pass trips ENHANCE_YOUR_CALM
    /// rather than queuing an unbounded number of PONGs into `outbuf`.
    #[test]
    fn ping_flood_trips_enhance_your_calm() {
        let mut c = H2Conn::new(Limits::default(), None);
        let mut wire = Vec::new();
        wire.extend_from_slice(CLIENT_PREFACE);
        frame::write_settings(&mut wire, &[]);
        // Well past MAX_CONTROL_ACKS_PER_PASS PINGs in a single received() pass.
        for _ in 0..(MAX_CONTROL_ACKS_PER_PASS + 50) {
            frame::write_frame(&mut wire, ftype::PING, 0, 0, b"12345678");
        }
        c.received(&wire);

        assert!(c.wants_close());
        assert_eq!(
            frame_code(&c.take_out(), ftype::GOAWAY, 0),
            Some(errcode::ENHANCE_YOUR_CALM)
        );
    }

    /// Finding 1: reset-before-response churn that deliberately stays UNDER the
    /// ratio tripwire (by interleaving enough completed requests that
    /// `peer_resets <= 2*completed` throughout) still trips the absolute cap.
    /// This is the case the ratio-only heuristic missed.
    #[test]
    fn rapid_reset_absolute_cap_defeats_ratio_evasion() {
        let mut c = H2Conn::new(Limits::default(), None);
        let mut enc = HpackEncoder::new();
        let mut preface = Vec::new();
        preface.extend_from_slice(CLIENT_PREFACE);
        frame::write_settings(&mut preface, &[]);
        c.received(&preface);

        // Each round: complete 2 real requests, then open-and-reset 3 streams.
        // Over the run peer_resets = 1.5 * completed, so `peer_resets > 2*completed`
        // (the ratio tripwire) is NEVER true — only the absolute cap can catch
        // this. Run enough rounds to push reset_before_response past
        // RST_ABSOLUTE_CAP (3 resets/round → need > 500/3 ≈ 167 rounds; do 250).
        // Feed and drain per round so the completed requests don't overflow the
        // undrained `ready` queue (an unrelated ENHANCE_YOUR_CALM path).
        let mut next_sid = 1u32;
        for _ in 0..250 {
            let mut wire = Vec::new();
            for _ in 0..2 {
                // A complete request (END_STREAM on HEADERS) → counts as completed.
                wire.extend_from_slice(&client_request(
                    &mut enc,
                    next_sid,
                    &req_fields(b"/"),
                    None,
                ));
                next_sid += 2;
            }
            for _ in 0..3 {
                // Open a stream (HEADERS *without* END_STREAM, so it is not
                // delivered) then immediately reset it → reset-before-response.
                let block = enc.encode(&req_fields(b"/"));
                frame::write_frame(
                    &mut wire,
                    ftype::HEADERS,
                    flag::END_HEADERS,
                    next_sid,
                    &block,
                );
                frame::write_rst_stream(&mut wire, next_sid, errcode::NO_ERROR);
                next_sid += 2;
            }
            c.received(&wire);
            if c.wants_close() {
                break;
            }
            // Drain AND respond to delivered requests so they retire out of the
            // `streams` map (otherwise 128 undrained delivered streams would hit
            // the concurrency cap and stop `completed` from growing).
            while let Some((sid, _req)) = c.poll_request() {
                c.respond(sid, Response::text("ok"));
                let _ = c.take_out();
            }
        }

        assert!(
            c.wants_close(),
            "ratio-evading reset churn must still be torn down by the absolute cap"
        );
        assert_eq!(
            frame_code(&c.take_out(), ftype::GOAWAY, 0),
            Some(errcode::ENHANCE_YOUR_CALM)
        );
    }

    // ─── live handover (export_state / import_state) ─────────────────────

    /// Every frame in `out` as (header, payload).
    fn frames(out: &[u8]) -> Vec<(FrameHeader, Vec<u8>)> {
        let mut v = Vec::new();
        let mut pos = 0;
        while pos + 9 <= out.len() {
            let h = FrameHeader::parse(&out[pos..pos + 9]);
            v.push((h, out[pos + 9..pos + 9 + h.length].to_vec()));
            pos += 9 + h.length;
        }
        v
    }

    /// Preface + client SETTINGS + ACK of the server's SETTINGS, output drained:
    /// the connection is then idle and quiescent.
    fn establish(c: &mut H2Conn, peer_settings: &[(u16, u32)]) {
        let mut wire = Vec::new();
        wire.extend_from_slice(CLIENT_PREFACE);
        frame::write_settings(&mut wire, peer_settings);
        frame::write_settings_ack(&mut wire);
        c.received(&wire);
        let _ = c.take_out();
    }

    /// A GET carrying a custom header that the client encoder indexes.
    fn custom_req(path: &'static [u8]) -> Vec<HeaderField> {
        let mut f = req_fields(path);
        f.push(HeaderField::new(b"x-client", b"client-token-abc"));
        f
    }

    fn field<'a>(fields: &'a [HeaderField], name: &[u8]) -> Option<&'a [u8]> {
        fields
            .iter()
            .find(|f| f.name == name)
            .map(|f| f.value.as_slice())
    }

    #[test]
    fn handover_round_trip_mid_session() {
        let mut c = H2Conn::new(Limits::default(), Some("httpsd".into()));
        // The client's HPACK contexts live across the handover untouched.
        let mut enc = HpackEncoder::new();
        let mut dec = HpackDecoder::with_limits(8192, usize::MAX);
        // Peer settings that must still be honored after import.
        establish(
            &mut c,
            &[
                (settings::INITIAL_WINDOW_SIZE, 100_000),
                (settings::MAX_FRAME_SIZE, 20_000),
                (settings::HEADER_TABLE_SIZE, 8192),
            ],
        );
        assert!(c.is_quiescent());

        // Populate both dynamic tables: requests (client→server) and
        // responses (server→client) repeating custom headers.
        let mut sid_next = 1;
        for _ in 0..3 {
            c.received(&client_request(
                &mut enc,
                sid_next,
                &custom_req(b"/a"),
                None,
            ));
            let (sid, req) = c.poll_request().expect("request");
            assert_eq!(req.headers().get("x-client"), Some("client-token-abc"));
            c.respond(
                sid,
                Response::text("hi").header("x-resp", "server-token-xyz"),
            );
            let (h, d) = collect(&c.take_out(), sid);
            let f = dec.decode(&h).expect("response headers");
            assert_eq!(field(&f, b"x-resp"), Some(&b"server-token-xyz"[..]));
            assert_eq!(d, b"hi");
            sid_next += 2;
        }
        // Use up part of the connection send window.
        c.received(&client_request(
            &mut enc,
            sid_next,
            &req_fields(b"/b"),
            None,
        ));
        let (sid, _) = c.poll_request().unwrap();
        c.respond(sid, Response::new(StatusCode::OK).body(vec![7u8; 20_000]));
        let (h, d) = collect(&c.take_out(), sid);
        dec.decode(&h).unwrap();
        assert_eq!(d.len(), 20_000);
        sid_next += 2;
        // One open-then-reset stream, so the abuse counters are non-zero.
        let block = enc.encode(&req_fields(b"/r"));
        let mut wire = Vec::new();
        frame::write_frame(
            &mut wire,
            ftype::HEADERS,
            flag::END_HEADERS,
            sid_next,
            &block,
        );
        frame::write_rst_stream(&mut wire, sid_next, errcode::NO_ERROR);
        c.received(&wire);
        assert!(c.take_out().is_empty());
        sid_next += 2;

        assert!(c.is_quiescent());
        let window_left = c.conn_send_window;
        assert_eq!(window_left, 65_535 - 3 * 2 - 20_000);
        let counters = (
            c.peer_resets,
            c.completed,
            c.streams_opened,
            c.reset_before_response,
        );
        assert_eq!(counters, (1, 4, 5, 1));
        let last = c.last_peer_stream;
        let blob = c.export_state().expect("quiescent export");
        drop(c);

        let mut c =
            H2Conn::import_state(&blob, Limits::default(), Some("httpsd".into())).expect("import");
        assert!(c.is_quiescent());
        assert_eq!(
            c.export_state().unwrap(),
            blob,
            "re-export reproduces the blob: nothing was lost"
        );
        assert_eq!(
            (
                c.peer_resets,
                c.completed,
                c.streams_opened,
                c.reset_before_response
            ),
            counters
        );
        assert_eq!(c.last_peer_stream, last);

        // Late frames for streams closed before the handover are still
        // ignored, not protocol errors.
        let mut late = Vec::new();
        frame::write_window_update(&mut late, 1, 10);
        frame::write_rst_stream(&mut late, 3, errcode::NO_ERROR);
        c.received(&late);
        assert!(!c.wants_close());
        assert!(c.take_out().is_empty());

        // A request whose header block references pre-export dynamic entries.
        let fields = custom_req(b"/a");
        let wire = client_request(&mut enc, sid_next, &fields, None);
        let fresh = client_request(&mut HpackEncoder::new(), sid_next, &fields, None);
        assert!(wire.len() < fresh.len(), "block must use the dynamic table");
        c.received(&wire);
        let (sid, req) = c.poll_request().expect("request after import");
        assert_eq!(sid, sid_next);
        assert_eq!(req.headers().get("x-client"), Some("client-token-abc"));
        assert_eq!(req.path(), "/a");

        // A large response: only the connection window left at export may go.
        c.respond(
            sid,
            Response::new(StatusCode::OK)
                .header("x-resp", "server-token-xyz")
                .body(vec![9u8; 100_000]),
        );
        let out = c.take_out();
        let (h, d) = collect(&out, sid);
        assert!(
            HpackDecoder::with_limits(8192, usize::MAX)
                .decode(&h)
                .is_err(),
            "the response block must reference the pre-export dynamic table"
        );
        let f = dec.decode(&h).expect("client's pre-export decoder state");
        assert_eq!(field(&f, b":status"), Some(&b"200"[..]));
        assert_eq!(field(&f, b"x-resp"), Some(&b"server-token-xyz"[..]));
        assert_eq!(d.len() as i64, window_left);
        // The peer's MAX_FRAME_SIZE (20000) is still honored.
        let sizes: Vec<usize> = frames(&out)
            .iter()
            .filter(|(h, _)| h.ftype == ftype::DATA)
            .map(|(h, _)| h.length)
            .collect();
        assert!(sizes.iter().all(|&n| n <= 20_000));
        assert!(sizes.contains(&20_000));

        // Opening the connection window lets the rest out, bounded by the
        // stream window from the peer's INITIAL_WINDOW_SIZE (100000), which
        // exactly fits the body.
        let mut wu = Vec::new();
        frame::write_window_update(&mut wu, 0, 1 << 20);
        c.received(&wu);
        let out = c.take_out();
        let (_, rest) = collect(&out, sid);
        assert_eq!(d.len() + rest.len(), 100_000);
        assert!(has_end_stream(&out, ftype::DATA, sid));

        // Stream ids at or below last_peer_stream stay closed for good.
        c.received(&client_request(&mut enc, 3, &req_fields(b"/old"), None));
        assert!(c.wants_close());
        assert_eq!(
            frame_code(&c.take_out(), ftype::GOAWAY, 0),
            Some(errcode::PROTOCOL_ERROR)
        );
    }

    #[test]
    fn export_refused_unless_quiescent() {
        let refused = |c: &H2Conn| !c.is_quiescent() && c.export_state().is_err();

        // Before the preface.
        let mut c = H2Conn::new(Limits::default(), None);
        assert!(refused(&c));

        // Our SETTINGS not yet acknowledged by the peer.
        let mut wire = Vec::new();
        wire.extend_from_slice(CLIENT_PREFACE);
        frame::write_settings(&mut wire, &[]);
        c.received(&wire);
        let _ = c.take_out();
        assert!(refused(&c));
        let mut ack = Vec::new();
        frame::write_settings_ack(&mut ack);
        c.received(&ack);
        assert!(c.is_quiescent());

        // Pending output (our ACK of a new peer SETTINGS).
        let mut wire = Vec::new();
        frame::write_settings(&mut wire, &[(settings::MAX_FRAME_SIZE, 20_000)]);
        c.received(&wire);
        assert!(refused(&c));
        let _ = c.take_out();
        assert!(c.is_quiescent());

        // A partial frame in the input buffer.
        let mut ping = Vec::new();
        frame::write_frame(&mut ping, ftype::PING, 0, 0, b"12345678");
        c.received(&ping[..5]);
        assert!(refused(&c));
        c.received(&ping[5..]);
        assert!(refused(&c), "PING ACK not yet taken");
        let _ = c.take_out();
        assert!(c.is_quiescent());

        // A delivered request: undrained, then awaiting its response.
        let mut enc = HpackEncoder::new();
        c.received(&client_request(&mut enc, 1, &req_fields(b"/"), None));
        assert!(refused(&c));
        let (sid, _) = c.poll_request().unwrap();
        assert!(refused(&c));
        c.respond(sid, Response::text("ok"));
        assert!(refused(&c), "response not taken");
        let _ = c.take_out();
        assert!(c.is_quiescent());

        // A request whose body is still arriving.
        let block = enc.encode(&req_fields(b"/up"));
        let mut wire = Vec::new();
        frame::write_frame(&mut wire, ftype::HEADERS, flag::END_HEADERS, 3, &block);
        c.received(&wire);
        assert!(refused(&c));
        let mut wire = Vec::new();
        frame::write_frame(&mut wire, ftype::DATA, flag::END_STREAM, 3, b"x");
        c.received(&wire);
        let (sid, _) = c.poll_request().unwrap();
        c.respond(sid, Response::text("ok"));
        let _ = c.take_out();
        assert!(c.is_quiescent());

        // Mid-CONTINUATION.
        let block = enc.encode(&req_fields(b"/c"));
        let (a, b) = block.split_at(block.len() / 2);
        let mut wire = Vec::new();
        frame::write_frame(&mut wire, ftype::HEADERS, flag::END_STREAM, 5, a);
        c.received(&wire);
        assert!(refused(&c));
        let mut wire = Vec::new();
        frame::write_frame(&mut wire, ftype::CONTINUATION, flag::END_HEADERS, 5, b);
        c.received(&wire);
        let (sid, _) = c.poll_request().unwrap();
        c.respond(sid, Response::text("ok"));
        let _ = c.take_out();
        assert!(c.is_quiescent());

        // A response blocked on flow control is an open stream.
        c.received(&client_request(&mut enc, 7, &req_fields(b"/big"), None));
        let (sid, _) = c.poll_request().unwrap();
        c.respond(sid, Response::new(StatusCode::OK).body(vec![0u8; 200_000]));
        let _ = c.take_out();
        assert!(refused(&c));
        let mut rst = Vec::new();
        frame::write_rst_stream(&mut rst, sid, errcode::NO_ERROR);
        c.received(&rst);
        assert!(c.is_quiescent());

        // GOAWAY from the peer, and a connection error (GOAWAY sent).
        let mut c2 = H2Conn::new(Limits::default(), None);
        establish(&mut c2, &[]);
        let mut wire = Vec::new();
        frame::write_goaway(&mut wire, 0, errcode::NO_ERROR);
        c2.received(&wire);
        assert!(refused(&c2));
        let mut wire = Vec::new();
        frame::write_window_update(&mut wire, 0, 0); // zero increment
        c.received(&wire);
        let _ = c.take_out();
        assert!(refused(&c));
    }

    /// Replace (or with `None`, drop) the value of tag `t` in a handover blob.
    fn patch(blob: &[u8], t: u16, value: Option<&[u8]>) -> Vec<u8> {
        let mut out = blob[..5].to_vec();
        let mut rest = &blob[5..];
        while !rest.is_empty() {
            let tg = u16::from_le_bytes([rest[0], rest[1]]);
            let len = u32::from_le_bytes([rest[2], rest[3], rest[4], rest[5]]) as usize;
            let mut v = &rest[6..6 + len];
            rest = &rest[6 + len..];
            if tg == t {
                match value {
                    Some(nv) => v = nv,
                    None => continue,
                }
            }
            out.extend_from_slice(&tg.to_le_bytes());
            out.extend_from_slice(&(v.len() as u32).to_le_bytes());
            out.extend_from_slice(v);
        }
        out
    }

    fn get_field(blob: &[u8], t: u16) -> Vec<u8> {
        handover::Fields::parse(blob, tag::ALL)
            .unwrap()
            .bytes(t)
            .unwrap()
            .to_vec()
    }

    #[test]
    fn import_rejects_bad_blobs() {
        let mut c = H2Conn::new(Limits::default(), None);
        let mut enc = HpackEncoder::new();
        establish(&mut c, &[]);
        c.received(&client_request(&mut enc, 1, &custom_req(b"/"), None));
        let (sid, _) = c.poll_request().unwrap();
        c.respond(sid, Response::text("ok").header("x-resp", "v"));
        let _ = c.take_out();
        let blob = c.export_state().unwrap();
        let import = |b: &[u8]| H2Conn::import_state(b, Limits::default(), None);
        assert!(import(&blob).is_ok());

        // Every truncation fails (a cut at a record boundary loses a
        // required field).
        for n in 0..blob.len() {
            assert!(import(&blob[..n]).is_err(), "prefix {n}");
        }
        // Unknown format version.
        let mut v = blob.clone();
        v[4] = 2;
        let Err(Error::Upgrade(msg)) = import(&v) else {
            panic!("version 2 accepted");
        };
        assert!(msg.contains("version"), "{msg}");
        // Arbitrary corruption never panics (some flips, e.g. in a counter,
        // still decode to a valid state).
        for i in 0..blob.len() {
            for x in [0x01u8, 0x80, 0xff] {
                let mut b = blob.clone();
                b[i] ^= x;
                let _ = import(&b);
            }
        }
        // Trailing garbage that is not a whole record.
        let mut t = blob.clone();
        t.push(0);
        assert!(import(&t).is_err());
        // A record length far past the end.
        let mut t = blob.clone();
        t.extend_from_slice(&0x0077u16.to_le_bytes());
        t.extend_from_slice(&u32::MAX.to_le_bytes());
        assert!(import(&t).is_err());
        // Unknown fields: skipped unless critical.
        let mut t = blob.clone();
        t.extend_from_slice(&0x0077u16.to_le_bytes());
        t.extend_from_slice(&1u32.to_le_bytes());
        t.push(1);
        assert!(import(&t).is_ok());
        let mut t = blob.clone();
        t.extend_from_slice(&(handover::CRITICAL | 0x77).to_le_bytes());
        t.extend_from_slice(&1u32.to_le_bytes());
        t.push(1);
        assert!(import(&t).is_err());
        // Duplicate and missing fields.
        let mut t = blob.clone();
        t.extend_from_slice(&tag::LAST_PEER_STREAM.to_le_bytes());
        t.extend_from_slice(&4u32.to_le_bytes());
        t.extend_from_slice(&1u32.to_le_bytes());
        assert!(import(&t).is_err());
        for &t in tag::ALL {
            assert!(import(&patch(&blob, t, None)).is_err(), "missing {t}");
        }
        // Out-of-range or inconsistent values.
        let bad: &[(u16, Vec<u8>)] = &[
            (tag::LAST_PEER_STREAM, 2u32.to_le_bytes().to_vec()),
            (tag::LAST_PEER_STREAM, 0x8000_0001u32.to_le_bytes().to_vec()),
            (
                tag::CONN_SEND_WINDOW,
                (MAX_WINDOW + 1).to_le_bytes().to_vec(),
            ),
            (tag::CONN_SEND_WINDOW, (-1i64).to_le_bytes().to_vec()),
            (
                tag::PEER_INITIAL_WINDOW,
                0x8000_0000u32.to_le_bytes().to_vec(),
            ),
            (tag::PEER_MAX_FRAME, 100u32.to_le_bytes().to_vec()),
            (tag::LOCAL_MAX_FRAME, 0x0100_0000u32.to_le_bytes().to_vec()),
            (tag::LOCAL_MAX_CONCURRENT, 0u32.to_le_bytes().to_vec()),
            (tag::PEER_RESETS, 1u32.to_le_bytes().to_vec()), // wrong width
            (tag::HPACK_ENC, get_field(&blob, tag::HPACK_DEC)), // wrong kind
            (tag::HPACK_DEC, get_field(&blob, tag::HPACK_ENC)),
            (tag::HPACK_DEC, b"HPAK".to_vec()),
        ];
        for (t, v) in bad {
            assert!(import(&patch(&blob, *t, Some(v))).is_err(), "tag {t}");
        }
        // The patch helper itself round-trips a valid value.
        let same = get_field(&blob, tag::LAST_PEER_STREAM);
        assert!(import(&patch(&blob, tag::LAST_PEER_STREAM, Some(&same))).is_ok());
    }
}
