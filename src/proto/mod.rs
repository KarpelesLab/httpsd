//! The sans-I/O HTTP/1.x protocol core: value types plus the [`H1Conn`] engine.
//!
//! Nothing in this module performs I/O. The types here describe HTTP messages
//! and the [`H1Conn`] state machine turns a byte stream into [`Request`]s and
//! serializes [`Response`]s back into bytes. Runtimes in [`crate::rt`] supply
//! the sockets.

mod conn;
#[cfg(any(feature = "h2", feature = "h3"))]
mod fields;
mod headers;
mod info;
mod method;
mod request;
mod response;
mod status;
mod stream;
mod version;

#[cfg(all(
    unix,
    feature = "upgrade",
    any(feature = "rt-threadpool", feature = "rt-mio", feature = "rt-tokio")
))]
pub(crate) use conn::H1Idle;
pub use conn::{H1Conn, Limits, http_date};
pub use headers::Headers;
pub use info::ConnInfo;
pub use method::Method;
pub use request::Request;
pub use response::{Body, Response};
pub use status::StatusCode;
pub use stream::BodySender;
pub use version::Version;

#[cfg(feature = "h2")]
pub(crate) use fields::RequestHead;
#[cfg(any(feature = "h2", feature = "h3"))]
pub(crate) use fields::{request_head, response_fields};
pub(crate) use response::read_at_exact;
#[cfg(any(feature = "h2", feature = "h3"))]
pub(crate) use response::{Avail, OutBody};
pub(crate) use stream::Waker;
