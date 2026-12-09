//! The few system calls the handover needs that `std` does not expose:
//! descriptor passing over a Unix socket (`SCM_RIGHTS`), the close-on-exec
//! flag, and an anonymous state file.
#![allow(unsafe_code)]

use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;

/// Most descriptors one `recvmsg` can return (Linux's `SCM_MAX_FD`). The
/// ancillary buffer is sized for this, so the kernel never has to truncate.
const MAX_RECV_FDS: usize = 253;

#[cfg(any(target_os = "linux", target_os = "android", target_os = "freebsd"))]
const SEND_FLAGS: libc::c_int = libc::MSG_NOSIGNAL;
#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "freebsd")))]
const SEND_FLAGS: libc::c_int = 0;

#[cfg(any(target_os = "linux", target_os = "android", target_os = "freebsd"))]
const RECV_FLAGS: libc::c_int = libc::MSG_CMSG_CLOEXEC;
#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "freebsd")))]
const RECV_FLAGS: libc::c_int = 0;

/// Read and remove an environment variable.
///
/// Only sound while no other thread reads or writes the environment;
/// [`Upgrade::from_env`](super::Upgrade::from_env) documents that it must be
/// called before any other thread starts.
pub(crate) fn take_env(key: &str) -> Option<std::ffi::OsString> {
    let value = std::env::var_os(key)?;
    // SAFETY: see above — the caller runs single-threaded.
    unsafe { std::env::remove_var(key) };
    Some(value)
}

/// Set or clear `FD_CLOEXEC` on `fd`.
pub(crate) fn set_cloexec(fd: RawFd, on: bool) -> io::Result<()> {
    // SAFETY: F_GETFD/F_SETFD only touch the descriptor-table flags of `fd`;
    // an invalid `fd` yields EBADF.
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFD);
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        let new = if on {
            flags | libc::FD_CLOEXEC
        } else {
            flags & !libc::FD_CLOEXEC
        };
        if new != flags && libc::fcntl(fd, libc::F_SETFD, new) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Duplicate `fd` (close-on-exec), so the handover keeps the socket alive
/// independently of the runtime that uses it.
pub(crate) fn dup(fd: BorrowedFd<'_>) -> io::Result<OwnedFd> {
    fd.try_clone_to_owned()
}

/// Whether `fd` is an open descriptor.
pub(crate) fn is_open(fd: RawFd) -> bool {
    // SAFETY: F_GETFD on any integer is harmless; EBADF means "not open".
    unsafe { libc::fcntl(fd, libc::F_GETFD) >= 0 }
}

/// Take ownership of an inherited descriptor number, after checking it is open.
/// Rejects the standard streams, which are never handed over.
pub(crate) fn adopt(fd: RawFd) -> io::Result<OwnedFd> {
    if fd <= 2 || !is_open(fd) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("inherited descriptor {fd} is not open"),
        ));
    }
    set_cloexec(fd, true)?;
    // SAFETY: `fd` is open and, per the handover protocol, was passed to this
    // process for it to own; each number is adopted at most once (the caller
    // de-duplicates).
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// The socket type (`SOCK_STREAM`, `SOCK_DGRAM`, …) of `fd`.
pub(crate) fn socket_type(fd: BorrowedFd<'_>) -> io::Result<libc::c_int> {
    let mut ty: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `ty`/`len` are valid out-pointers of the advertised size.
    let r = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_TYPE,
            (&mut ty as *mut libc::c_int).cast(),
            &mut len,
        )
    };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(ty)
}

/// Write all of `data` to `sock`, attaching `fds` (as `SCM_RIGHTS`) to its
/// first byte.
pub(crate) fn send_with_fds(sock: &UnixStream, data: &[u8], fds: &[RawFd]) -> io::Result<()> {
    use std::io::Write;
    if fds.is_empty() {
        return (&*sock).write_all(data);
    }
    assert!(
        !data.is_empty(),
        "descriptors must ride on at least one byte"
    );
    let fd_bytes = std::mem::size_of_val(fds);
    // SAFETY: CMSG_SPACE is a pure size computation.
    let space = unsafe { libc::CMSG_SPACE(fd_bytes as u32) } as usize;
    // u64-backed so the buffer is suitably aligned for `cmsghdr`.
    let mut control = vec![0u64; space.div_ceil(8)];
    let sent = loop {
        let mut iov = libc::iovec {
            iov_base: data.as_ptr() as *mut libc::c_void,
            iov_len: data.len(),
        };
        // SAFETY: zeroed msghdr is a valid "empty" value; the fields we set
        // point into `iov`/`control`, which outlive the sendmsg call.
        let r = unsafe {
            let mut msg: libc::msghdr = std::mem::zeroed();
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = control.as_mut_ptr().cast();
            msg.msg_controllen = space as _;
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(fd_bytes as u32) as _;
            std::ptr::copy_nonoverlapping(
                fds.as_ptr().cast::<u8>(),
                libc::CMSG_DATA(cmsg),
                fd_bytes,
            );
            libc::sendmsg(sock.as_raw_fd(), &msg, SEND_FLAGS)
        };
        if r >= 0 {
            break r as usize;
        }
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    };
    // The descriptors went with the first chunk; the rest is plain bytes.
    (&*sock).write_all(&data[sent..])
}

/// Read from `sock` into `buf`, appending any received descriptors to `fds`.
/// Returns the byte count (0 at end of stream). Honors the socket's read
/// timeout (`WouldBlock`/`TimedOut` when it expires).
pub(crate) fn recv_with_fds(
    sock: &UnixStream,
    buf: &mut [u8],
    fds: &mut Vec<OwnedFd>,
) -> io::Result<usize> {
    let max_bytes = MAX_RECV_FDS * std::mem::size_of::<RawFd>();
    // SAFETY: pure size computation.
    let space = unsafe { libc::CMSG_SPACE(max_bytes as u32) } as usize;
    let mut control = vec![0u64; space.div_ceil(8)];
    loop {
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: buf.len(),
        };
        // SAFETY: as in `send_with_fds`; the kernel writes at most
        // `msg_controllen` bytes of control data and `buf.len()` bytes of data.
        let (r, msg) = unsafe {
            let mut msg: libc::msghdr = std::mem::zeroed();
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = control.as_mut_ptr().cast();
            msg.msg_controllen = space as _;
            let r = libc::recvmsg(sock.as_raw_fd(), &mut msg, RECV_FLAGS);
            (r, msg)
        };
        if r < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        // Take ownership of every received descriptor first, so none leaks
        // even if we then reject the message.
        // SAFETY: walking the control buffer the kernel just filled, with the
        // libc CMSG_* accessors; each SCM_RIGHTS payload is an array of fds
        // that now belong to this process.
        unsafe {
            let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
            while !cmsg.is_null() {
                if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                    let data = libc::CMSG_DATA(cmsg);
                    let len = (*cmsg).cmsg_len as usize - (data as usize - cmsg as usize);
                    for i in 0..len / std::mem::size_of::<RawFd>() {
                        let fd = std::ptr::read_unaligned(data.cast::<RawFd>().add(i));
                        fds.push(OwnedFd::from_raw_fd(fd));
                    }
                }
                cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
            }
        }
        if RECV_FLAGS == 0 {
            for fd in fds.iter() {
                set_cloexec(fd.as_raw_fd(), true)?;
            }
        }
        if msg.msg_flags & libc::MSG_CTRUNC != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "handover descriptors were truncated",
            ));
        }
        return Ok(r as usize);
    }
}

/// An anonymous, close-on-exec, read/write file for the exec-mode state: a
/// memfd on Linux/Android, an unlinked temporary file elsewhere.
pub(crate) fn state_file() -> io::Result<File> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        // SAFETY: the name is a valid NUL-terminated string; on success the
        // returned descriptor is new and owned by us.
        let fd = unsafe { libc::memfd_create(c"httpsd-upgrade".as_ptr(), libc::MFD_CLOEXEC) };
        if fd >= 0 {
            return Ok(unsafe { File::from_raw_fd(fd) });
        }
        // Fall through (e.g. seccomp-filtered memfd_create) to a temp file.
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let path = std::env::temp_dir().join(format!(
        ".httpsd-upgrade-{}-{nanos}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    use std::os::unix::fs::OpenOptionsExt;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)?;
    std::fs::remove_file(&path)?;
    Ok(file)
}

/// Ask a child process to exit (`SIGTERM`), unlike [`Child::kill`]'s
/// `SIGKILL`. The caller must not have reaped it yet (no successful `wait`
/// or `try_wait` returning a status), so its PID cannot have been reused.
///
/// [`Child::kill`]: std::process::Child::kill
pub(crate) fn terminate(child: &std::process::Child) -> io::Result<()> {
    let pid = libc::pid_t::try_from(child.id())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "PID out of range"))?;
    // SAFETY: plain syscall on integer arguments. `pid` names our own child,
    // which stays a zombie (holding its PID) until reaped, so the signal
    // cannot reach an unrelated process.
    if unsafe { libc::kill(pid, libc::SIGTERM) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Seek, Write};

    #[test]
    fn terminate_sends_sigterm() {
        use std::os::unix::process::ExitStatusExt;
        let mut child = std::process::Command::new("/bin/sh")
            .args(["-c", "sleep 30"])
            .spawn()
            .unwrap();
        terminate(&child).unwrap();
        let status = child.wait().unwrap();
        assert_eq!(status.signal(), Some(libc::SIGTERM));
    }
    use std::os::fd::AsFd;

    #[test]
    fn passes_descriptors_over_a_socket() {
        let (a, b) = UnixStream::pair().unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        send_with_fds(&a, b"hello", &[listener.as_raw_fd()]).unwrap();
        drop(listener);

        let mut buf = [0u8; 16];
        let mut fds = Vec::new();
        let n = recv_with_fds(&b, &mut buf, &mut fds).unwrap();
        assert_eq!(&buf[..n], b"hello");
        assert_eq!(fds.len(), 1);
        assert_eq!(socket_type(fds[0].as_fd()).unwrap(), libc::SOCK_STREAM);
        // The received descriptor is close-on-exec and is the same socket.
        let flags = unsafe { libc::fcntl(fds[0].as_raw_fd(), libc::F_GETFD) };
        assert_ne!(flags & libc::FD_CLOEXEC, 0);
        let l = std::net::TcpListener::from(fds.pop().unwrap());
        assert_eq!(l.local_addr().unwrap(), addr);
    }

    #[test]
    fn cloexec_toggles() {
        let f = state_file().unwrap();
        let fd = f.as_raw_fd();
        set_cloexec(fd, false).unwrap();
        assert_eq!(
            unsafe { libc::fcntl(fd, libc::F_GETFD) } & libc::FD_CLOEXEC,
            0
        );
        set_cloexec(fd, true).unwrap();
        assert_ne!(
            unsafe { libc::fcntl(fd, libc::F_GETFD) } & libc::FD_CLOEXEC,
            0
        );
    }

    #[test]
    fn state_file_is_readable_after_rewind() {
        let mut f = state_file().unwrap();
        f.write_all(b"state").unwrap();
        f.rewind().unwrap();
        let mut s = String::new();
        f.read_to_string(&mut s).unwrap();
        assert_eq!(s, "state");
    }

    #[test]
    fn adopt_rejects_closed_and_std_descriptors() {
        assert!(adopt(0).is_err());
        assert!(adopt(1_000_000).is_err());
    }
}
