// SPDX-License-Identifier: MPL-2.0
//! The Unix listener behind the request sockets and the admin socket.
//!
//! It accepts connections without asking the kernel for the peer's address, which neither socket uses: a Unix request
//! connection is identified by its peer credentials and any caller token, and an admin connection by its peer
//! credentials.

use std::future::poll_fn;
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream as StdUnixStream};
use std::task::{Context, Poll, ready};

use rustix::net::{SocketFlags, accept_with};
use tokio::io::Interest;
use tokio::net::UnixStream;
use tokio::net::unix::SocketAddr;

/// A listening Unix socket registered with the runtime's reactor. Dropping it deregisters and closes the socket.
#[derive(Debug)]
pub(crate) struct AsyncUnixListener {
    /// The listening socket. Nothing reads from it or writes to it: tokio's `UnixStream` can wait until a socket is
    /// readable and then run another call on it, here `accept4`. Tokio's `UnixListener` has only its own accept, which
    /// reads the peer's address, and `AsyncFd` can be made only with `unsafe` or a deprecated call.
    socket: UnixStream,
}

impl AsyncUnixListener {
    /// Makes `listener` non-blocking and registers it. Like tokio's own listeners, it panics outside an async runtime.
    pub(crate) fn new(listener: UnixListener) -> io::Result<Self> {
        listener.set_nonblocking(true)?;
        let socket = UnixStream::from_std(StdUnixStream::from(OwnedFd::from(listener)))?;
        Ok(Self { socket })
    }

    /// Waits for the next connection. Cancelling it loses no connection.
    pub(crate) async fn accept(&self) -> io::Result<UnixStream> {
        poll_fn(|cx| self.poll_accept(cx)).await
    }

    /// Polls for the next connection, whose stream is close-on-exec and non-blocking. Only the last task to poll is
    /// woken.
    ///
    /// Unlike a stream from tokio's listener, the stream is not assumed ready: `try_write` fails until the reactor has
    /// reported it writable.
    pub(crate) fn poll_accept(&self, cx: &mut Context<'_>) -> Poll<io::Result<UnixStream>> {
        loop {
            ready!(self.socket.poll_read_ready(cx))?;
            match self.socket.try_io(Interest::READABLE, || self.accept_now()) {
                // No connection is waiting after all. `try_io` cleared the readiness, so the next poll waits for one.
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                // The stream is registered outside `try_io`, so an error from that cannot clear the readiness.
                accepted => return Poll::Ready(accepted.and_then(|stream| UnixStream::from_std(stream.into()))),
            }
        }
    }

    /// Accepts a waiting connection without reading its peer's address.
    fn accept_now(&self) -> io::Result<OwnedFd> {
        Ok(accept_with(&self.socket, SocketFlags::CLOEXEC | SocketFlags::NONBLOCK)?)
    }

    /// The address the socket is bound to.
    pub(crate) fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }
}

impl AsFd for AsyncUnixListener {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.socket.as_fd()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use std::os::unix::net::UnixStream as Client;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::time::Duration;

    use rustix::fs::{OFlags, fcntl_getfl};
    use rustix::io::{FdFlags, fcntl_getfd};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    const WAIT: Duration = Duration::from_secs(5);
    /// How long nothing must be accepted.
    const QUIET: Duration = Duration::from_millis(50);

    static NEXT: AtomicU32 = AtomicU32::new(0);

    /// A socket path, removed on drop.
    struct SocketPath(PathBuf);

    impl SocketPath {
        fn new() -> Self {
            let n = NEXT.fetch_add(1, Ordering::Relaxed);
            let path = PathBuf::from(format!("/tmp/iv-aul-{}-{n}.sock", std::process::id()));
            let _ = std::fs::remove_file(&path);
            Self(path)
        }

        fn connect(&self) -> Client {
            Client::connect(&self.0).unwrap()
        }
    }

    impl Drop for SocketPath {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    async fn accept(listener: &AsyncUnixListener) -> UnixStream {
        tokio::time::timeout(WAIT, listener.accept()).await.unwrap().unwrap()
    }

    async fn accepts_nothing(listener: &AsyncUnixListener) -> bool {
        tokio::time::timeout(QUIET, listener.accept()).await.is_err()
    }

    #[tokio::test]
    async fn an_accepted_stream_carries_data_both_ways_and_is_close_on_exec_and_non_blocking() {
        let path = SocketPath::new();
        let listener = AsyncUnixListener::new(UnixListener::bind(&path.0).unwrap()).unwrap();
        assert_eq!(listener.local_addr().unwrap().as_pathname(), Some(path.0.as_path()));
        let mut client = UnixStream::connect(&path.0).await.unwrap();
        let mut stream = accept(&listener).await;

        assert!(fcntl_getfd(&stream).unwrap().contains(FdFlags::CLOEXEC));
        assert!(fcntl_getfl(&stream).unwrap().contains(OFlags::NONBLOCK));
        let mut received = [0; 4];
        client.write_all(b"ping").await.unwrap();
        stream.read_exact(&mut received).await.unwrap();
        assert_eq!(&received, b"ping");
        stream.write_all(b"pong").await.unwrap();
        client.read_exact(&mut received).await.unwrap();
        assert_eq!(&received, b"pong");
    }

    #[tokio::test]
    async fn every_waiting_connection_is_accepted_and_then_one_that_arrives_later() {
        let path = SocketPath::new();
        let listener = AsyncUnixListener::new(UnixListener::bind(&path.0).unwrap()).unwrap();
        let waiting: Vec<_> = std::iter::repeat_with(|| path.connect()).take(5).collect();
        for _ in &waiting {
            accept(&listener).await;
        }
        assert!(accepts_nothing(&listener).await);

        let (_stream, _client) = tokio::join!(accept(&listener), async {
            tokio::time::sleep(QUIET).await;
            path.connect()
        });
    }

    #[tokio::test]
    async fn a_cancelled_accept_loses_no_connection() {
        let path = SocketPath::new();
        let listener = AsyncUnixListener::new(UnixListener::bind(&path.0).unwrap()).unwrap();
        assert!(accepts_nothing(&listener).await);
        let _client = path.connect();
        accept(&listener).await;
    }

    /// Readiness is cleared only once the kernel says nothing is waiting, and the next connection still wakes it.
    #[tokio::test]
    async fn a_connection_taken_elsewhere_leaves_the_listener_waiting_for_the_next() {
        let path = SocketPath::new();
        let socket = UnixListener::bind(&path.0).unwrap();
        let other = socket.try_clone().unwrap();
        let listener = AsyncUnixListener::new(socket).unwrap();
        let _taken = path.connect();
        tokio::time::timeout(WAIT, listener.socket.readable()).await.unwrap().unwrap();
        other.accept().unwrap();
        assert!(accepts_nothing(&listener).await);

        let _client = path.connect();
        accept(&listener).await;
    }
}
