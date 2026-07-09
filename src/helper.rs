use crate::{error::HelperError, error::SocketError, socket};
use nix::unistd::execvp;
use std::{convert::Infallible, ffi::CString, os::fd::IntoRawFd, path::Path};

type HelperResult<T> = std::result::Result<T, HelperError>;

pub const ACK: u8 = 0x06;
const SYNC_TIMEOUT_SECS: i64 = 5;
const SYNC_TIMEOUT_MICROS: i64 = 0;

pub fn setup_sandbox(path: &Path, commands: &[String]) -> HelperResult<Infallible> {
    if commands.is_empty() {
        return Err(HelperError::EmptyCommands);
    }

    let c_strings: Vec<CString> = commands
        .iter()
        .map(|arg| CString::new(arg.as_str()))
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| HelperError::InvalidCommandArgument(format!("interior NUL byte in command argument: {e}")))?;

    let sync = socket::UnixSeqpacket::connect(path)?;
    sync.set_recv_timeout(SYNC_TIMEOUT_SECS, SYNC_TIMEOUT_MICROS)?;
    sync.set_send_timeout(SYNC_TIMEOUT_SECS, SYNC_TIMEOUT_MICROS)?;

    let close_fd = sync.recv_fd()?;
    // Extract raw fd — it must stay open for the child process after execvp
    // so we unlink it from OwnedFd drop. If execvp fails, we close it manually.
    let close_raw_fd = close_fd.into_raw_fd();

    let n = sync.send(&[ACK])?;
    assert_eq!(n, 1, "SEQPACKET send must be atomic for 1 byte ACK");
    drop(sync);

    let program = &c_strings[0];
    match execvp(program, &c_strings) {
        Err(e) => {
            let _ = nix::unistd::close(close_raw_fd);
            Err(HelperError::Sync(SocketError::System(e)))
        }
        Ok(_) => unreachable!("execvp replaces the process image on success"),
    }
}
