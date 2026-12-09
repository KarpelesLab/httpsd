# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.2](https://github.com/KarpelesLab/httpsd/compare/v0.2.1...v0.2.2) - 2026-12-09

### Other

- event-loop probation crash keeps the new process up for 3s
- a controlled loop checks its commands at least every 200ms
- a pause cancels the pending accept at once
- run each health check on its own thread, with a timeout
- probation on the mio and tokio runtimes, channel watcher unit test
- spawn-mode probation, rollback and takeover end to end
- existing spawn-mode upgrade tests hand over without probation
- upgrade probation and rollback; exec mode cannot roll back
- probation with automatic rollback for spawn handovers
- don't hand over a process still taking over from its predecessor
- HTTP/3 connections busy past the migration timeout, drain bound
- finish busy HTTP/3 connections past the migration timeout
- let a handover close every connection it gives up on
- HTTP/2 handover on mio and tokio, single-runtime builds
- test that acme-tls/1 connections are never exported
- move connections on mio and tokio without rt-threadpool
- notice an exec handover while waiting for a ClientHello
- join the redirect loop instead of a limiter-keyed drain registry
- only send HTTP/2 connections to a process that imports them
- end-to-end tests and docs for HTTP/3 connection handover
- move HTTP/3 connections across seamless upgrades
- end-to-end handover of ACME-routed TLS and redirect connections
- wait for redirect-listener connections during an upgrade
- end-to-end connection handover on mio and tokio, and across runtimes
- move open connections across upgrades on the mio and tokio runtimes
- trigger hooks so event loops wake at once
- refuse an HTTP/2 handover state without TLS
- end-to-end tests for HTTP/2 connection handover
- hand idle HTTP/2 connections over in seamless upgrades
- credit the connection window for DATA on streams we no longer hold
- end-to-end tests and docs for connection handover
- move open HTTP/1 connections to the new process
- route by generation-tagged CIDs; hooks to forward, export and import connections
- export/import the HTTP/3 state of a quiescent connection
- export and import an idle connection's state for seamless upgrades
- add a versioned TLV container for live-handover state
- report the new process's exit however the handover noticed it
- hand listening sockets to a new process for seamless upgrades
- require purecrypto 0.10.9 and compcol 0.8.3

## [0.2.1](https://github.com/KarpelesLab/httpsd/compare/v0.2.0...v0.2.1) - 2026-11-13

### Other

- gate the signal numbers with the handlers that use them
- build, test and release the binary with fullrust
- Support the libc-free fullrust target (x86_64-unknown-linux-fullrust)

## [0.2.0](https://github.com/KarpelesLab/httpsd/compare/v0.1.4...v0.2.0) - 2026-11-04

### Other

- make SessionConfig non_exhaustive
- keep StaticFiles UnwindSafe + RefUnwindSafe
- warning-free builds and passing tests on every feature set
- opt-in compatibility mode for emulating other servers (php -S)
- make request Limits configurable on Server
- don't count handler time against the slowloris throughput window

## [0.1.4](https://github.com/KarpelesLab/httpsd/compare/v0.1.3...v0.1.4) - 2026-10-24

### Other

- require purecrypto 0.10.3
- select ACME certificates from ClientHellos that span two datagrams
- report SNI when the ClientHello spans two datagrams; README: SAPI features
- connection info and streamed bodies on every runtime
- public Body::file, custom reason phrase, byte header values, stream bodies
- update to purecrypto 0.10, compcol 0.7, rsurl 0.1.19; MSRV 1.95

## [0.1.3](https://github.com/KarpelesLab/httpsd/compare/v0.1.2...v0.1.3) - 2026-09-27

### Other

- update to purecrypto 0.9
- stop tracking Cargo.lock

## [0.1.2](https://github.com/KarpelesLab/httpsd/compare/v0.1.1...v0.1.2) - 2026-09-13

### Fixed

- *(h3)* enforce max field-section size and harden frame-length cast
- *(quic)* anchor loss-recovery timers to connection construction

### Other

- mark AcmeConfig and AcmeFileConfig non_exhaustive
- pin the MSRV job to 1.89, matching Cargo.toml
- use as_chunks in parse_settings (newer clippy)
- update to purecrypto 0.8, toml 1.1, and latest minors
- use ? instead of match in find_subslice (newer clippy)
- drop needless borrow in reload test helper
- SIGHUP reloads static certs + works in config mode
- thread ReloadableAcceptor through the static-TLS path
- add ReloadableAcceptor for hot cert reload
- reset accepted sockets to blocking for Windows portability
- signal-driven graceful shutdown + SIGHUP cert reload
- add AcmeManager::reload() to clear cached certs
- Shutdown primitive + graceful drain across runtimes
- expose max_conns_per_ip (F6)
- thread the per-IP limiter through the TCP runtimes (F6)
- add per-IP concurrent-connection limiter (F6)
- close TOCTOU/symlink-escape with race-free confined open
- silence dead_code for still_root_after_drop on non-unix
- harden connection engine against five HTTP/2 DoS findings
- add MIN_PROGRESS slow-trickle floor to serve loop
- fix accept-backoff loop freeze and EINTR shutdown
- verify gid drop and fail when still root [MED]
- route on percent-decoded path, reject encoded separators [HIGH]
- require https:// for the ACME directory URL
- authoritative host validation at ACME entry points
- create key temp file with O_EXCL + target mode (no world-readable race)
- fix percent-decode trailing triplet, canonicalize root once, 404 on symlink escape
- fix three request-parsing security findings
- Stop tracking .claude/ (accidentally committed Claude memory)
- add a default host for SNI-less connections
- parse the leaf cert for expiry, not the whole chain

## [0.1.1](https://github.com/KarpelesLab/httpsd/compare/v0.1.0...v0.1.1) - 2026-06-30

### Fixed

- *(h3)* reclaim and cap request-stream state (MEDIUM)
- *(quic)* bound connection table against spoofed-source flood (HIGH)

### Other

- Keep Body an opaque struct to preserve the public API (semver)
- don't stream a body in response to HEAD
- Serve static files as streaming bodies; keep File bodies uncompressed
- Stream HTTP/3 file bodies as QUIC send capacity allows
- Stream HTTP/2 file bodies under flow control without buffering
- Stream HTTP/1 file bodies in bounded chunks across all runtimes
- Add file-backed streaming Body with positioned reads
- CLI + config: privdrop orchestration and Server header control
- Add privilege-drop core + bind-readiness handshake
- Fix O(n²) DoS in HTTP/1 parser (incremental header scan + chunked decode)
- *(threadpool)* avoid unused_mut warning when acme feature is off
- harden private-key handling (audit LOW findings)
- Fix static-file security findings: dotfiles, range reads, nosniff, gzip on 206
- *(gdns)* strip control chars from redirect Location (defense in depth)
- *(mio)* cap connection map and reap idle / slow-trickle peers
- *(tokio)* add connection cap and read/handshake timeouts
- *(threadpool)* bound slow-trickle slowloris and fix ACME 1-worker deadlock
- *(manager)* bound issuance state and add negative caching
- *(json)* cap parse recursion depth and input length
- *(jose)* validate SEC1 point in xy() instead of panicking
- enforce per-connection resource limits (security hardening)
- Fix HTTP/1.x parser/serializer security findings in conn.rs
- Include acme in the cli feature so the default binary can issue certs
- Harden the thread-pool runtime against connection-exhaustion DoS
- Back off and rate-limit on accept() errors to prevent EMFILE busy-loop
- drop redundant plain-transport copies and per-route path splits
- Add http-crate interop behind the `http` feature
- Add ergonomic routing layer behind the `router` feature
- Format h2 response_fields (rustfmt)
- Fix CI: move h2 response_fields before its test module; qualify TlsStream doc link
