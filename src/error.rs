use thiserror::Error;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Error, Debug)]
pub enum Error {
    #[error("Sandbox error: {0}")]
    Sandbox(#[from] SandboxError),

    #[error("Helper setup error: {0}")]
    Helper(#[from] HelperError),

    #[error("CLI validation error: {0}")]
    CliValidation(#[from] CliValidationError),
}

#[derive(Error, Debug)]
pub enum SandboxError {
    #[error("Wayland subsystem error: {0}")]
    Wayland(#[from] WaylandError),

    #[error("Systemd orchestration error: {0}")]
    Systemd(#[from] SystemdError),
}

#[derive(Error, Debug)]
pub enum CliValidationError {
    #[error("app_id is empty")]
    EmptyAppId,

    #[error("app_id is too long (max 200)")]
    AppIdTooLong,

    #[error("app_id contains invalid character, only allows ASCII letters, digits, ':', '-', '_', and '.'")]
    InvalidAppIdChar,

    #[error("invalid KEY=VALUE format: {0}")]
    InvalidEnvFormat(String),

    #[error("KEY is empty")]
    EmptyKey,

    #[error("'{0}' is a reserved environment variable")]
    PreservedKey(String),

    #[error("invalid KEY: '{0}' starts with number or special character")]
    KeyStartsWithInvalid(String),

    #[error("invalid KEY: '{0}' contains invalid characters — only ASCII letters, digits, and underscore allowed")]
    KeyContainsInvalid(String),

    #[error("invalid sync socket: {0}")]
    InvalidSyncSocket(String),
}

#[derive(Error, Debug)]
pub enum WaylandError {
    #[error("Security context extension not supported by host")]
    ExtensionUnsupported,

    #[error("Sandbox security contract violation: {0}")]
    ContractViolation(String),

    #[error("Wayland socket or proxy pipe I/O failed: {0}")]
    Io(WaylandIoError),

    #[error("Unsatisfied environment: {0}")]
    UnsatisfiedEnv(String),
}

#[derive(Debug, Error)]
#[error("{0}")]
pub struct WaylandIoError(std::io::Error);

impl From<std::io::Error> for WaylandError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(WaylandIoError(e))
    }
}

impl From<nix::errno::Errno> for WaylandError {
    fn from(e: nix::errno::Errno) -> Self {
        Self::Io(WaylandIoError(std::io::Error::other(e)))
    }
}

#[derive(Error, Debug)]
pub enum SystemdError {
    #[error("D-Bus transport failure: {0}")]
    DBus(#[from] zbus::Error),

    #[error("Systemd rejected transient unit: {0}")]
    UnitRejected(String),

    #[error("Systemd job execution failed: {0}")]
    JobFailed(String),

    #[error("Invalid transient unit property: {0}")]
    InvalidProperty(String),

    #[error("Sandbox process abnormal exit: {0}")]
    ProcessAborted(String),
}

#[derive(Error, Debug)]
pub enum SocketError {
    #[error("System error: {0}")]
    System(#[from] nix::Error),

    #[error("Socket I/O failed: {0}")]
    Io(SocketIoError),

    #[error("Invalid data: {0}")]
    InvalidData(String),

    #[error("Control message buffer truncated")]
    Truncated,
}

#[derive(Debug, Error)]
#[error("{0}")]
pub struct SocketIoError(std::io::Error);

impl From<std::io::Error> for SocketError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(SocketIoError(e))
    }
}

#[derive(Error, Debug)]
pub enum HelperError {
    #[error("Sync error: {0}")]
    Sync(#[from] SocketError),

    #[error("commands cannot be empty")]
    EmptyCommands,

    #[error("invalid command argument (interior NUL byte): {0}")]
    InvalidCommandArgument(String),
}
