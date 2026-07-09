//! Wayland security-context management.
//!
//! Verifies `XDG_RUNTIME_DIR`, creates an isolated instance directory
//! underneath it, and manages the lifecycle of a Wayland security context.

use std::{
    env::var_os,
    fs, io,
    os::fd::OwnedFd,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    sync::LazyLock,
};

use nix::{
    errno::Errno,
    fcntl::{self, OFlag},
    sys::stat::{self, fstat, mkdirat},
    unistd::getuid,
};
use rand::distr::{Distribution, slice::Choose};

use crate::error::WaylandError;
use crate::utils::ResultExt;

const INSTANCE_DIR_NAME_LEN: usize = 6;
const XDG_RUNTIME_DIR_MODE: u32 = 0o700;

const CHARSET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz1234567890_";
static CHARSET_DIST: LazyLock<Choose<'static, u8>> =
    LazyLock::new(|| Choose::new(CHARSET).expect("Invariant: static charset is non-empty"));

/// A Wayland security context attached to a temporary directory.
///
/// The directory is created under `XDG_RUNTIME_DIR` and automatically
/// cleaned up when the context is dropped.
pub struct SecurityContext {
    base_dir: PathBuf,
}

impl Drop for SecurityContext {
    fn drop(&mut self) {
        if let Err(e) = fs::remove_dir_all(&self.base_dir).ignore_err_if(|e| e.kind() == io::ErrorKind::NotFound) {
            eprintln!("failed to remove {}: {}", self.base_dir.display(), e);
        }
    }
}

fn generate_random_string(len: usize) -> String {
    let mut rng = rand::rng();
    CHARSET_DIST
        .sample_iter(&mut rng)
        .take(len)
        .map(|&byte| byte as char)
        .collect()
}

/// Check if `mode` has the `S_IFDIR` file type bit set (POSIX `S_ISDIR`).
const fn mode_is_dir(mode: u32) -> bool {
    const S_IFMT: u32 = 0o170_000;
    const S_IFDIR: u32 = 0o40_000;
    mode & S_IFMT == S_IFDIR
}

/// Open `dir` with `O_DIRECTORY | O_NOFOLLOW` and verify ownership and
/// permissions, returning an fd pinned to the directory.
///
/// The returned fd keeps the verified directory's inode alive. Use the fd
/// with fd-relative operations (e.g. mkdirat) to eliminate TOCTOU races
/// between verification and subsequent subdirectory creation.
fn ensure_xdg_runtime_dir(dir: &Path) -> Result<OwnedFd, WaylandError> {
    let open_flags = OFlag::O_DIRECTORY | OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;

    let fd = match fcntl::open(dir, open_flags, stat::Mode::empty()) {
        Ok(fd) => fd,
        Err(Errno::ENOENT) => {
            // Does not exist — create it with 0o700, then re-open.
            fs::DirBuilder::new().mode(XDG_RUNTIME_DIR_MODE).create(dir)?;
            fcntl::open(dir, open_flags, stat::Mode::empty())?
        }
        Err(e) => {
            return Err(WaylandError::UnsatisfiedEnv(format!(
                "failed to open {}: {e}",
                dir.display()
            )));
        }
    };

    let meta = fstat(&fd)?;

    if !mode_is_dir(meta.st_mode) {
        return Err(WaylandError::UnsatisfiedEnv(format!(
            "{} exists but is not a directory",
            dir.display()
        )));
    }

    if meta.st_uid != getuid().as_raw() {
        return Err(WaylandError::UnsatisfiedEnv(format!(
            "{} is owned by UID {} instead of current user",
            dir.display(),
            meta.st_uid
        )));
    }

    let mode = meta.st_mode & 0o777;
    if mode != XDG_RUNTIME_DIR_MODE {
        return Err(WaylandError::UnsatisfiedEnv(format!(
            "{} has insecure permissions {:#o}, expected {:#o} (check umask)",
            dir.display(),
            mode,
            XDG_RUNTIME_DIR_MODE,
        )));
    }

    Ok(fd)
}

impl SecurityContext {
    /// Create a new security context under `$XDG_RUNTIME_DIR`.
    ///
    /// Validates that the runtime directory exists with correct ownership
    /// and permissions, then creates a uniquely-named instance directory.
    pub fn new() -> Result<Self, WaylandError> {
        let env = var_os("XDG_RUNTIME_DIR")
            .ok_or_else(|| WaylandError::UnsatisfiedEnv("XDG_RUNTIME_DIR is not set".to_string()))?;
        let dir = PathBuf::from(env);
        let dir_fd = ensure_xdg_runtime_dir(&dir)?;

        let instance = generate_random_string(INSTANCE_DIR_NAME_LEN);
        let dir_name = format!("wsexec-{instance}");
        let base_dir = dir.join(&dir_name);

        // Use fd-relative mkdirat to close the TOCTOU window between
        // verification (ensure_xdg_runtime_dir) and subdirectory creation.
        match mkdirat(&dir_fd, dir_name.as_str(), stat::Mode::S_IRWXU) {
            Ok(()) => {}
            Err(Errno::EEXIST) => {
                return Err(WaylandError::UnsatisfiedEnv(format!(
                    "instance directory already exists: {}",
                    base_dir.display()
                )));
            }
            Err(e) => return Err(WaylandError::from(e)),
        }

        drop(dir_fd);

        Ok(Self { base_dir })
    }

    #[allow(clippy::unused_self, clippy::missing_const_for_fn)]
    /// Set up the Wayland security context.
    ///
    /// This configures the sandboxed environment and applies security
    /// context restrictions before the child process starts.
    pub fn setup(&self) -> Result<(), WaylandError> {
        todo!("Implement security context setup for Wayland");
    }
}
