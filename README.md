# httpsd

[![CI](https://github.com/KarpelesLab/httpsd/actions/workflows/ci.yml/badge.svg)](https://github.com/KarpelesLab/httpsd/actions/workflows/ci.yml)
[![crates.io](https://img.shields.io/crates/v/httpsd.svg)](https://crates.io/crates/httpsd)
[![docs.rs](https://img.shields.io/docsrs/httpsd)](https://docs.rs/httpsd)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

A pure-Rust HTTP server (HTTP/1.1, HTTP/2, and HTTP/3) with a **sans-I/O core**
and **pluggable runtimes**.

Use it as a library — drop in your own handler and pick the runtime that fits
(blocking thread pool, [tokio](https://tokio.rs), or [mio](https://github.com/tokio-rs/mio)) —
or as a command-line server that serves a directory or a TOML config file.

- **Sans-I/O protocol core.** [`proto::H1Conn`](src/proto/conn.rs) turns bytes into
  `Request`s and serializes `Response`s back into bytes. It owns no socket, so it
  is trivially testable and reusable across every runtime.
- **HTTP/1.1, HTTP/2, and HTTP/3.** One synchronous [`Handler`](src/handler.rs)
  serves all three. HTTP/2 is negotiated via ALPN on the TLS server; HTTP/3 runs
  over QUIC/UDP.
- **TLS & QUIC via [purecrypto](https://crates.io/crates/purecrypto).** HTTPS is
  built on purecrypto's own sans-I/O TLS 1.2/1.3 engine and HTTP/3 on its QUIC
  stack — no OpenSSL, no C.
- **Compression via [compcol](https://crates.io/crates/compcol).** gzip/deflate
  response compression, plus HPACK (HTTP/2) and QPACK (HTTP/3) header coding.
- **Automatic certificates (ACME).** On-demand issuance keyed on SNI
  (Let's Encrypt or any ACME CA), TLS-ALPN-01 + HTTP-01 challenges, on-disk
  persistence and renewal. HTTP is redirected to HTTPS by default; bare-IP
  requests are redirected to a resolvable `g-dns.net` host.
- **No mandatory async runtime.** The default build is a blocking thread pool;
  tokio and mio are opt-in.

## Quick start (CLI)

Install with `cargo install httpsd`, or take the prebuilt Linux x86-64 binary
attached to each [release](https://github.com/KarpelesLab/httpsd/releases). The
release binary is built with [fullrust](https://github.com/KarpelesLab/fullrust):
a fully static executable that links no libc and needs only the kernel, so the
same file runs on any distribution.

```sh
# Serve the current directory over HTTP on 127.0.0.1:8080
httpsd

# Serve a specific directory on a chosen address
httpsd ./public -l 0.0.0.0:8080

# HTTPS with a real certificate
httpsd ./public -l 0.0.0.0:8443 --tls-cert cert.pem --tls-key key.pem

# HTTPS with an ephemeral self-signed cert (development)
httpsd ./public -l 127.0.0.1:8443 --self-signed

# Also serve HTTP/3 over QUIC/UDP on the same port (requires TLS)
httpsd ./public -l 127.0.0.1:8443 --self-signed --http3

# Automatic HTTPS with Let's Encrypt (issues certs on demand, per SNI)
httpsd /srv/www -l 0.0.0.0:443 --http 0.0.0.0:80 \
    --acme-accept-tos --acme-email you@example.com

# Run from a config file (see samples/config.toml)
httpsd -c config.toml
```

HTTP/2 is negotiated automatically over HTTPS (ALPN `h2`); clients that don't
support it fall back to HTTP/1.1. **HTTP/3 is served on UDP by default** whenever
a TLS certificate is configured (use `--no-http3` to disable), and advertised via
`Alt-Svc` so browsers upgrade after the first request.

> HTTP/3 currently requires a static certificate (`--tls-cert`/`--self-signed`).
> On-demand ACME certificates over HTTP/3 await a QUIC ClientHello/SNI peek in
> `purecrypto` (QUIC carries the same TLS SNI, but inside the encrypted Initial
> packet, so per-connection selection needs the engine to expose it
> pre-handshake — the h3 analog of the TCP path's `peek_client_hello`).

Run `httpsd --help` for all options.

## Quick start (library)

```rust
use httpsd::{Server, Response, Request};

fn main() -> httpsd::Result<()> {
    Server::bind("127.0.0.1:8080")?
        .handler(|req: &Request| Response::text(format!("you asked for {}", req.path())))
        .run() // blocking thread-pool runtime
}
```

Routing (feature `router`, on by default) — match by method and path, with
`:id` params and `*rest` wildcards. Handlers may return anything that
implements `IntoResponse` (`&str`, `String`, `(StatusCode, _)`, `Result<_, _>`,
…), so `?` works inside a handler:

```rust
use httpsd::{Server, Request, Response, StatusCode};
use httpsd::router::Router;

let app = Router::new()
    .get("/", |_req: &Request| "hello world")
    .get("/users/:id", |req: &Request| {
        Response::text(format!("user {}", req.param("id").unwrap_or("?")))
    })
    .post("/users", |_req: &Request| (StatusCode::CREATED, "created"))
    .get("/static/*path", |req: &Request| {
        format!("file: {}", req.param("path").unwrap_or(""))
    });

Server::bind("127.0.0.1:8080")?.handler(app).run()?;
```

Serve static files:

```rust
use httpsd::Server;

Server::bind("0.0.0.0:8080")?
    .serve_dir("./public")
    .workers(8)
    .run()?;
```

Enable HTTPS:

```rust
use httpsd::{Server, tls::TlsAcceptor};

let acceptor = TlsAcceptor::from_pem_files("cert.pem", "key.pem")?;
Server::bind("0.0.0.0:8443")?
    .serve_dir("./public")
    .tls(acceptor)
    .run()?;
```

### Choosing a runtime

The same `Server` drives any compiled-in runtime:

```rust
server.run()?;             // rt-threadpool: blocking accept loop + worker pool
server.run_tokio().await?; // rt-tokio: one async task per connection
server.run_mio()?;         // rt-mio: single-thread readiness event loop
server.run_h3()?;          // h3: QUIC/UDP event loop (HTTP/3)
```

The TCP runtimes serve HTTP/1.1 and (over TLS) HTTP/2; `run_h3` serves HTTP/3
on UDP. To offer all three, run a TCP runtime and `run_h3` on separate threads
sharing the same [`TlsAcceptor`](src/tls.rs).

A custom handler is just `Fn(&Request) -> Response` (or anything implementing
[`Handler`](src/handler.rs)). Because the core is sans-I/O, one synchronous
handler works identically under all three runtimes.

Handlers also get what an application server (CGI/PHP-style SAPI) needs:

- `req.peer_addr()`, `req.local_addr()`, `req.is_secure()`, and `req.conn()`
  for the TLS version, cipher, ALPN and SNI.
- `Body::channel()` streams a response while it is being generated (chunked on
  HTTP/1.1, DATA frames on HTTP/2 and HTTP/3). The `BodySender` blocks when the
  client reads slowly and reports when the client disconnects:

  ```rust
  use httpsd::{Body, Request, Response, StatusCode};

  fn events(_req: &Request) -> Response {
      let (tx, body) = Body::channel();
      std::thread::spawn(move || {
          while tx.send("data: tick\n\n").is_ok() {
              std::thread::sleep(std::time::Duration::from_secs(1));
          }
      });
      Response::new(StatusCode::OK)
          .header("Content-Type", "text/event-stream")
          .body(body)
  }
  ```
- `Body::file(Arc<File>, offset, len)` / `Body::from_file(file)` send a file the
  handler opened without reading it into memory.
- `Response::with_reason("My Reason")` sets a custom HTTP/1.x reason phrase.
- `Headers::append_bytes` / `get_bytes` carry non-UTF-8 header values
  (RFC 9110 obs-text) byte for byte.
- `Server::max_body_bytes(n)` (or `Server::limits(Limits { .. })`) raises or
  lowers the buffered request-body cap (16 MiB by default). Time a handler
  spends running never counts against the connection's idle/slowloris timers,
  so a handler may take minutes.
- `StaticFiles::content_type(|path| ..)` replaces the built-in MIME table
  (returning `None` sends no `Content-Type`); `httpsd::proto::http_date`
  formats `Date`/`Last-Modified` values.

To emulate another server byte for byte (for example PHP's built-in `php -S`,
whose test suite compares raw responses), two opt-in escape hatches exist:

- `Server::lenient_h1(true)` accepts bare-LF line endings and colon-less header
  lines, and exposes each request's head exactly as received via
  `req.raw_head()`. Don't enable it behind a proxy: lenient parsing is what
  request smuggling feeds on.
- `Response::with_raw_head(bytes)` sends the given status line and headers
  verbatim on HTTP/1 (caller-chosen version, header order and names; no
  `Server`, `Date` or framing headers added), then the body as-is, and closes
  the connection to delimit it. HTTP/2 and HTTP/3 ignore it and use the
  response's status and headers.

## Automatic certificates (ACME)

With `--acme-accept-tos` (you accept the CA's terms of service) the server
obtains certificates on demand: when a TLS ClientHello arrives for a host it has
no certificate for, it issues one from the ACME CA and persists it, then serves
it. Defaults chosen for safety:

- **Challenges:** TLS-ALPN-01 (all on 443) is tried first; HTTP-01 is a fallback
  when the `--http` listener is running.
- **Storage:** `/var/lib/httpsd` (FHS persistent state) → falls back to
  `$XDG_DATA_HOME/httpsd` when not root. Account key `0600`, dirs `0700`,
  atomic writes. (Never `/run` — tmpfs would cause re-issuance storms.)
- **Loopback** peers never trigger issuance — they get a self-signed cert.
- **Scope:** `--host-whitelist a.com,b.com` restricts which hosts may be issued;
  otherwise any SNI host is attempted. First issuance blocks the handshake
  (single-flight per host); renewal happens within 30 days of expiry.
- **HTTPS-first:** plain-HTTP requests are `308`-redirected to HTTPS unless
  `--allow-http`. A request to a bare IP (or with no `Host`) is redirected to
  `https://<base32(ip)>.g-dns.net/…`, which resolves back to that IP so the
  follow-up request carries a real SNI host.
- **HSTS:** `--hsts` (optionally `--hsts-max-age`, `--hsts-include-subdomains`,
  `--hsts-preload`) sends `Strict-Transport-Security` on HTTPS responses only.

```sh
httpsd /srv/www -l 0.0.0.0:443 --http 0.0.0.0:80 \
    --acme-accept-tos --acme-email you@example.com --acme-staging
```

Drop `--acme-staging` for production Let's Encrypt; `--acme-directory URL` points
at any other ACME CA. ACME currently runs under the thread-pool runtime.

## Seamless upgrades

With the `upgrade` feature (Unix), a server can hand its listening sockets to a new
binary, so switching versions never refuses a connection. Make one
`httpsd::upgrade::Upgrade` per process, early in `main`, and attach it to every server:

```rust
let upgrade = httpsd::upgrade::Upgrade::from_env()?; // inherits sockets if we're the new process
Server::bind("0.0.0.0:443")?.upgrade(upgrade.clone()) /* … */ .run()?;
```

When a new binary is installed, start it in one of two ways:

- `upgrade.spawn_with(|env| Command::new(bin).envs(env).spawn())` starts the new process
  **alongside** this one. The sockets travel over a Unix socket. This process stops
  accepting only once the new one reports it is serving, then moves its open
  connections over (see below), finishes the rest and `run()` returns. If the new
  binary fails to start, this process keeps serving.
- `upgrade.exec_with(|env| Command::new(bin).envs(env).exec())` replaces the process
  **in place**, keeping its PID. Open connections are collected and inherited by the new
  image; meanwhile new connections wait in the kernel backlog. There is no rollback: once
  `exec` succeeded the old image is gone, so a new binary that crashes afterwards leaves
  the service down until something restarts it. Use `spawn_with` when rollback matters.

With `spawn_with`, the new process is first **on probation** (`upgrade.set_probation(…)`,
default 10 s; zero hands over at once): this process stops accepting — new connections
(and new HTTP/3 connections) go to the new process — but keeps serving its own open
connections, and keeps its sockets. If the new process fails meanwhile — it exits or
crashes, closes the handover channel, gives up (`upgrade.abort(reason)` in the new
process), or the optional `upgrade.set_health_check(|| …)` fails (polled every
`set_health_check_interval(…)`, default 1 s, and once more at the end; connections to
the public address reach the new process during the probation, so such a check tests
the new binary) — the new process is stopped (`SIGTERM`, then `SIGKILL`), this process
resumes accepting at once and `spawn_with` returns an error: the upgrade is rolled back.
Only the connections the new process had accepted are lost. Past the probation the
handover proceeds and `spawn_with` returns `Ok(())`; it blocks until then, so call it
from a thread that may wait (an updater hook does).

Open connections are not dropped or drained: on every runtime (`run()`, `run_mio()`,
`run_tokio()`), each HTTP/1 and HTTP/2 connection — plain or TLS, including ACME
certificates — moves to the new process at its next idle point (no request in
progress, nothing left to send), with its TLS session and any input already received.
The client keeps its connection and simply gets its next response from the new binary.
A connection busy with a long response moves once that response is done. Connections
that cannot move — ones still busy after `upgrade.set_migration_timeout(…)` (default
30 s) — are finished by the old process (`spawn_with`) or closed (`exec_with`). An
older new binary that doesn't take connections simply gets none (spawn) or closes them
(exec); with `spawn_with`, HTTP/2 connections only go to a new binary that announces
it can import them (others are finished by the old process), so rolling back to an
older version doesn't cut them.

HTTP/3 connections (`run_h3()`) move too, QUIC connection and all: the client keeps
its connection and its next request is answered by the new binary. Both processes
share the UDP socket, and every connection ID starts with the issuing process's
*generation*, so a datagram says which process owns it. With `spawn_with`, the new
process reads the socket and passes the old one's datagrams back to it over the
handover channel; the old process keeps serving its connections that way (a
response in flight completes) and moves each one as soon as it is idle. It stops
once it has none left. A connection still busy at the migration timeout (a long
download, a long poll, requests back to back) is finished by the old process, like a
busy TCP connection: it is served until it closes or times out, and still moves if it
becomes idle meanwhile. `upgrade.set_h3_drain_timeout(…)` (default 10 min from the
handover) bounds this: connections left then are closed (`CONNECTION_CLOSE`, so the
clients reconnect at once, to the new binary) and the old `run_h3()` returns. New
requests are not refused meanwhile — a client retries a rejected request on the same
connection right away, which keeps it just as busy. With `exec_with`, the old
process refuses new HTTP/3 requests (clients retry them), moves its connections into
the new image as they become idle, and closes the rest at the migration timeout.
Releases up to 0.2.1 have no seamless upgrades at all: switching from one is a plain
restart, nothing is handed over.

This pairs with an auto-updater such as [rsupd](https://crates.io/crates/rsupd). Its
`UpdaterBuilder::on_restart` hook hands you the freshly installed binary:

```rust
let u = upgrade.clone();
rsupd::Updater::builder(env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"))
    .fingerprint_hex("…")
    .on_restart(move |restart| {
        u.spawn_with(|env| restart.startup_delay(0).envs(env).spawn())
            .map_err(|e| rsupd::Error::Other(e.to_string()))
    })
    .build()?
    .spawn_auto_update(false);
```

Under systemd, `exec_with` is the simple choice: with `spawn_with` the new process
outlives the old main PID, which systemd's default `KillMode=control-group` would kill
on exit; keeping `spawn_with` (and its rollback) there takes a unit set up for the main
PID to change.

## Configuration file

```toml
listen = "0.0.0.0:8080"        # or ["127.0.0.1:8080", "[::1]:8080"]
root = "./public"              # document root for static file serving
server_name = "httpsd"
workers = 8
# max_body_bytes = 16777216    # buffered request-body cap (default 16 MiB)

[tls]
cert = "cert.pem"              # PEM chain, leaf first
key  = "key.pem"               # PKCS#8 / PKCS#1 RSA / SEC1 EC
# self_signed = ["localhost"]  # alternatively, generate an ephemeral cert

[compress]
enabled = true
min_size = 256
```

See [`samples/config.toml`](samples/config.toml).

## Feature flags

| Feature         | Default | Description                                              |
|-----------------|:-------:|----------------------------------------------------------|
| `cli`           |   ✓     | The `httpsd` binary (implies `config` + `rt-threadpool`).|
| `rt-threadpool` |   ✓     | Blocking accept loop backed by a worker thread pool.     |
| `tls`           |   ✓     | HTTPS via `purecrypto`.                                  |
| `compress`      |   ✓     | gzip/deflate response compression via `compcol`.         |
| `h2`            |   ✓     | HTTP/2 over TLS (ALPN); HPACK via `compcol`.             |
| `h3`            |   ✓     | HTTP/3 over QUIC/UDP; QPACK via `compcol`, QUIC via `purecrypto`. |
| `router`        |   ✓     | `Router` (method/path matching, `:id` params) + `IntoResponse`; dependency-free. |
| `http`          |         | `From`/`TryFrom` interop with the [`http`](https://docs.rs/http) crate's types. |
| `acme`          |         | Automatic certificates (ACME); ACME HTTP client via `rsurl`. |
| `config`        |         | TOML configuration loading (pulled in by `cli`).         |
| `rt-tokio`      |         | Asynchronous tokio runtime.                              |
| `rt-mio`        |         | Single-thread mio event-loop runtime.                    |
| `upgrade`       |         | Seamless binary upgrades (Unix): hand the sockets to a new process. |

To use httpsd as a lean embeddable library — say, tokio HTTPS without the CLI:

```toml
[dependencies]
httpsd = { version = "0.1", default-features = false, features = ["rt-tokio", "tls", "compress"] }
```

## Static, libc-free builds (fullrust)

httpsd builds unmodified for
[fullrust](https://github.com/KarpelesLab/fullrust)'s
`x86_64-unknown-linux-fullrust` target, whose standard library talks to the
kernel through raw syscalls instead of libc. This is how the release binaries
are made:

```sh
docker run --rm -v "$PWD":/src ghcr.io/karpeleslab/fullrust:1.100 build --release --bin httpsd
# -> target/x86_64-unknown-linux-fullrust/release/httpsd
```

CI builds and tests the default feature set on that target. Two things differ
from a libc build:

- `--user NAME` / `[privdrop]` resolve user and group names from `/etc/passwd`
  and `/etc/group` only (no NSS — LDAP/SSSD accounts need a numeric id), and the
  privilege drop needs `/proc` mounted, since httpsd applies it to every thread
  itself.
- The `rt-tokio` and `rt-mio` runtimes depend on fullrust's patched tokio/mio,
  which currently trail the versions httpsd requires; use the default
  thread-pool runtime.

## Capabilities & limits

- HTTP/1.0 and HTTP/1.1 with persistent connections (keep-alive).
- HTTP/2 (RFC 9113) over TLS: HPACK, stream multiplexing, connection and
  per-stream flow control, SETTINGS/WINDOW_UPDATE/PING/RST_STREAM/GOAWAY.
- HTTP/3 (RFC 9114) over QUIC: control + QPACK streams, HEADERS/DATA framing,
  one connection per peer on a single UDP socket.
- Request bodies via `Content-Length` and chunked `Transfer-Encoding`
  (buffered), with configurable size limits.
- Streamed response bodies (`Body::channel`) on every protocol and runtime.
- `GET`/`HEAD` static file serving with MIME detection, directory `index.html`,
  `ETag`/`Last-Modified` conditional requests, and single-range (`206`) support.
- Path-traversal protection (rejects `..`, canonicalizes against the root).
- Response compression negotiated from `Accept-Encoding`, skipping
  already-compressed media types and tiny bodies.
- Automatic ACME certificates (RFC 8555) with TLS-ALPN-01 (RFC 8737) and
  HTTP-01 challenges, on-disk persistence, and renewal; HTTP→HTTPS and
  bare-IP→`g-dns.net` redirects.

Verified against `curl` for HTTP/1.1, `--http2`, and `--http3-only`.

Out of scope for this version: streaming request bodies, HTTP/2 server push, QUIC connection migration, and async handler traits (handlers are
synchronous by design). HTTP/3 demultiplexes connections by peer address.

## License

MIT
