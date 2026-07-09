//! Unix `SEQPACKET` sockets with file descriptor passing via `SCM_RIGHTS`.
//!
//! Provides [`UnixSeqpacketListener`] and [`UnixSeqpacket`] wrappers
//! around raw `SEQPACKET` sockets for single-fd `SCM_RIGHTS` transfer.

use std::{
    fs::remove_file,
    io::{self, IoSlice, IoSliceMut},
    os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd},
    path::Path,
};

use nix::{
    cmsg_space,
    sys::socket::{
        self, AddressFamily, Backlog, ControlMessage, ControlMessageOwned, MsgFlags, SockFlag, SockType,
        SockaddrStorage, UnixAddr, recvmsg, sendmsg, setsockopt, sockopt,
    },
    sys::time::TimeVal,
};

use crate::error::SocketError::{self, InvalidData};

type SocketResult<T> = std::result::Result<T, SocketError>;

/// A listening `SEQPACKET` Unix domain socket.
#[allow(dead_code)]
pub struct UnixSeqpacketListener {
    fd: OwnedFd,
}

#[allow(dead_code)]
impl UnixSeqpacketListener {
    /// Bind to and listen on `path`, removing any leftover socket file first.
    pub fn bind(path: &Path) -> SocketResult<Self> {
        let fd = socket::socket(AddressFamily::Unix, SockType::SeqPacket, SockFlag::SOCK_CLOEXEC, None)?;
        if let Err(error) = remove_file(path)
            && error.kind() != io::ErrorKind::NotFound
        {
            return Err(error.into());
        }

        let addr = UnixAddr::new(path)?;
        socket::bind(fd.as_raw_fd(), &addr)?;
        socket::listen(&fd, Backlog::MAXCONN)?;

        Ok(Self { fd })
    }

    /// Accept a new connection, returning a [`UnixSeqpacket`] for the client.
    pub fn accept(&self) -> SocketResult<UnixSeqpacket> {
        let client_fd = socket::accept4(self.fd.as_raw_fd(), SockFlag::SOCK_CLOEXEC)?;
        // SAFETY: `accept4` returns a newly-created file descriptor from the kernel.
        // No other code owns this fd, and no aliased copy exists. The fd is
        // guaranteed non-negative on success, so taking ownership is safe.
        #[expect(unsafe_code)]
        Ok(UnixSeqpacket {
            fd: unsafe { OwnedFd::from_raw_fd(client_fd) },
        })
    }
}

/// A connected `SEQPACKET` Unix domain socket.
pub struct UnixSeqpacket {
    fd: OwnedFd,
}

impl UnixSeqpacket {
    /// Connect to a listening `SEQPACKET` socket at `path`.
    pub fn connect(path: &Path) -> SocketResult<Self> {
        let fd = socket::socket(AddressFamily::Unix, SockType::SeqPacket, SockFlag::SOCK_CLOEXEC, None)?;
        let addr = UnixAddr::new(path)?;
        socket::connect(fd.as_raw_fd(), &addr)?;
        Ok(Self { fd })
    }

    /// Send a single file descriptor via `SCM_RIGHTS`.
    #[allow(dead_code)]
    pub fn send_fd(&self, fd: BorrowedFd) -> SocketResult<()> {
        let raw_fd = fd.as_raw_fd();
        let iov: [IoSlice; 0] = [];
        let cmsgs = [ControlMessage::ScmRights(&[raw_fd])];
        sendmsg::<SockaddrStorage>(self.fd.as_raw_fd(), &iov, &cmsgs, MsgFlags::empty(), None)?;
        Ok(())
    }

    /// Receive exactly one file descriptor via `SCM_RIGHTS`.
    pub fn recv_fd(&self) -> SocketResult<OwnedFd> {
        let mut iov: [IoSliceMut; 0] = [];
        let mut cmsg_buf = cmsg_space!([RawFd; 2]);

        let msg = recvmsg::<SockaddrStorage>(self.fd.as_raw_fd(), &mut iov, Some(&mut cmsg_buf), MsgFlags::empty())?;

        if msg.flags.contains(MsgFlags::MSG_CTRUNC) {
            return Err(SocketError::Truncated);
        }

        let mut received_fds = Vec::with_capacity(1);
        for cmsg in msg.cmsgs()? {
            if let ControlMessageOwned::ScmRights(fds) = cmsg {
                for &fd in &fds {
                    if fd < 0 {
                        return Err(InvalidData("received invalid (negative) fd".to_string()));
                    }
                    // SAFETY: Each fd was sent via SCM_RIGHTS from the connected peer,
                    // which transferred ownership to us. The peer no longer holds a
                    // reference to this fd. We have verified that it is non-negative.
                    #[expect(unsafe_code)]
                    received_fds.push(unsafe { OwnedFd::from_raw_fd(fd) });
                }
            }
        }

        if received_fds.len() != 1 {
            return Err(InvalidData(format!(
                "expected exactly 1 fd in SCM_RIGHTS, got {}",
                received_fds.len()
            )));
        }

        Ok(received_fds.pop().expect("len == 1 verified above"))
    }

    /// Send data to the peer.
    pub fn send(&self, buf: &[u8]) -> SocketResult<usize> {
        Ok(nix::sys::socket::send(self.fd.as_raw_fd(), buf, MsgFlags::empty())?)
    }

    /// Receive data from the peer.
    #[allow(dead_code)]
    pub fn recv(&self, buf: &mut [u8]) -> SocketResult<usize> {
        Ok(nix::sys::socket::recv(self.fd.as_raw_fd(), buf, MsgFlags::empty())?)
    }

    /// Set the receive timeout.
    pub fn set_recv_timeout(&self, secs: i64, micros: i64) -> SocketResult<()> {
        let timeout = TimeVal::new(secs, micros);
        setsockopt(&self.fd, sockopt::ReceiveTimeout, &timeout)?;
        Ok(())
    }

    /// Set the send timeout.
    pub fn set_send_timeout(&self, secs: i64, micros: i64) -> SocketResult<()> {
        let timeout = TimeVal::new(secs, micros);
        setsockopt(&self.fd, sockopt::SendTimeout, &timeout)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsFd;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Barrier};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn unique_sock_path() -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "wsexec_socket_{}",
            TEST_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("test.sock")
    }

    #[test]
    fn bind_connect_accept() {
        let sock_path = unique_sock_path();
        let listener = UnixSeqpacketListener::bind(&sock_path).unwrap();
        let cleanup_path = sock_path.clone();

        let handle = std::thread::spawn(move || {
            let _client = UnixSeqpacket::connect(&sock_path).unwrap();
        });

        let _server = listener.accept().unwrap();
        handle.join().expect("client thread panicked");
        let _ = std::fs::remove_file(&cleanup_path);
    }

    #[test]
    fn roundtrip_send_recv_fd() {
        // NOTE: threads share the fd table, so this doesn't verify cross-process
        // fd transfer via SCM_RIGHTS. That's exercised by the integration test.
        let sock_path = unique_sock_path();
        let listener = UnixSeqpacketListener::bind(&sock_path).unwrap();
        let barrier = Arc::new(Barrier::new(2));

        let (pipe_rx, pipe_tx) = nix::unistd::pipe().unwrap();

        let barrier_clone = Arc::clone(&barrier);
        let child_sock_path = sock_path.clone();
        let handle = std::thread::spawn(move || {
            let client = UnixSeqpacket::connect(&child_sock_path).unwrap();
            let recv_fd = client.recv_fd().unwrap();
            drop(client);

            barrier_clone.wait();

            let mut buf = [0u8; 5];
            match nix::unistd::read(&recv_fd, &mut buf) {
                Ok(5) if &buf == b"hello" => {}
                _ => panic!("child: unexpected read result"),
            }
        });

        let server = listener.accept().unwrap();
        server.send_fd(pipe_rx.as_fd()).unwrap();
        drop(server);
        drop(listener);

        barrier.wait();

        nix::unistd::write(&pipe_tx, b"hello").unwrap();
        drop(pipe_tx);
        drop(pipe_rx);

        handle.join().expect("child thread panicked");

        let _ = std::fs::remove_file(&sock_path);
    }
}
