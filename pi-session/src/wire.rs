//! Bounded one-line JSON exchanges over the pi server's abstract Unix sockets.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType, connect, socket_with};
use serde::Serialize;

/// Connects to abstract socket `@name` without blocking on a saturated listener.
pub(crate) fn connect_abstract(name: &str) -> Option<UnixStream> {
    let name = name.strip_prefix('@')?;
    let address = SocketAddrUnix::new_abstract_name(name.as_bytes()).ok()?;
    let fd = socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
        None,
    )
    .ok()?;
    connect(&fd, &address).ok()?;
    let stream = UnixStream::from(fd);
    stream.set_nonblocking(false).ok()?;
    Some(stream)
}

/// Encodes `value` as one JSON line of at most `limit` bytes.
pub(crate) fn encode_line(value: &impl Serialize, limit: usize) -> Option<Vec<u8>> {
    let mut encoded = serde_json::to_vec(value).ok()?;
    encoded.push(b'\n');
    (encoded.len() <= limit).then_some(encoded)
}

pub(crate) fn write_all_before(
    stream: &mut UnixStream,
    encoded: &[u8],
    deadline: Instant,
) -> Option<()> {
    let mut unsent = encoded;
    while !unsent.is_empty() {
        stream.set_write_timeout(Some(remaining(deadline)?)).ok()?;
        let count = stream.write(unsent).ok()?;
        if count == 0 {
            return None;
        }
        unsent = &unsent[count..];
    }
    Some(())
}

pub(crate) fn remaining(deadline: Instant) -> Option<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
}

/// Reads one newline-terminated line shorter than `limit` bytes, without the newline.
pub(crate) fn read_line(
    stream: &mut UnixStream,
    limit: usize,
    deadline: Instant,
) -> Option<Vec<u8>> {
    let mut result = Vec::new();
    let mut chunk = [0_u8; 512];
    loop {
        stream.set_read_timeout(Some(remaining(deadline)?)).ok()?;
        let count = stream.read(&mut chunk).ok()?;
        if count == 0 {
            return None;
        }
        if let Some(end) = chunk[..count].iter().position(|byte| *byte == b'\n') {
            if result.len() + end >= limit {
                return None;
            }
            result.extend_from_slice(&chunk[..end]);
            return Some(result);
        }
        if result.len() + count >= limit {
            return None;
        }
        result.extend_from_slice(&chunk[..count]);
    }
}
