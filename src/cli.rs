use std::{fmt, fs, os::unix::fs::FileTypeExt, path::PathBuf};

use clap::{ArgAction, Args, Parser, Subcommand};

use crate::error::CliValidationError;

/// A validated Wayland application ID.
///
/// Guaranteed to be non-empty, ≤200 bytes, and contain only ASCII
/// alphanumeric, `:`, `-`, `_`, and `.` characters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppId(String);

impl AsRef<str> for AppId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for AppId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// A validated environment variable in `KEY=VALUE` format.
///
/// Guaranteed to contain `=`, with a non-empty key that starts with
/// an ASCII letter or `_`, and consists only of ASCII alphanumeric or `_`.
/// Preserved keys (`WAYLAND_SOCKET`, `WAYLAND_DISPLAY`) are rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvVar {
    raw: String,
    eq_idx: usize,
}

impl EnvVar {
    /// Returns the key part (before `=`).
    #[allow(dead_code)]
    pub fn key(&self) -> &str {
        &self.raw[..self.eq_idx]
    }

    /// Returns the value part (after `=`).
    #[allow(dead_code)]
    pub fn value(&self) -> &str {
        &self.raw[self.eq_idx + 1..]
    }
}

impl AsRef<str> for EnvVar {
    fn as_ref(&self) -> &str {
        &self.raw
    }
}

impl fmt::Display for EnvVar {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.raw.fmt(f)
    }
}

#[derive(Parser, Debug)]
#[command(
    name = "wsexec",
    author = "Yuming He <ComixHe1895@outlook.com>",
    version,
    about = "Wayland Security Context Executor via Systemd",
    multicall = true
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    #[command(name = "wsexec")]
    Launcher(LauncherArgs),
    Helper(HelperArgs),
}

#[derive(Args, Debug)]
pub struct HelperArgs {
    /// Unix Domain Socket path for transfer close trigger fd
    #[arg(short, long, value_name = "PATH", required = true, value_parser = validate_sync_socket)]
    pub sync_socket: PathBuf,

    /// The command and arguments to execute inside the sandboxed environment (must be specified after '--')
    #[arg(last = true, required = true, value_name = "COMMANDS")]
    pub commands: Vec<String>,
}

#[derive(Args, Debug)]
pub struct LauncherArgs {
    /// Specify the Wayland App ID of the sandboxed application
    #[arg(short, long, value_name = "ID", required = true, value_parser = validate_app_id)]
    pub app_id: AppId,

    /// Enable network isolation to restrict the sandboxed application from accessing the network
    #[arg(short, long, action = ArgAction::SetTrue)]
    pub no_network: bool,

    /// Inject environment variables into the sandboxed process (format: KEY=VALUE). Can be specified multiple times
    #[arg(short, long, value_name = "KEY=VALUE", value_parser = validate_env)]
    pub env_vars: Vec<EnvVar>,

    /// The command and arguments to execute inside the sandboxed environment (must be specified after '--')
    #[arg(last = true, required = true, value_name = "COMMANDS")]
    pub commands: Vec<String>,
}

fn validate_sync_socket(path: &str) -> Result<PathBuf, CliValidationError> {
    let path = PathBuf::from(path);
    if !path.is_absolute() {
        return Err(CliValidationError::InvalidSyncSocket(
            "path is not absolute".to_string(),
        ));
    }

    let metadata = fs::metadata(&path)
        .map_err(|e| CliValidationError::InvalidSyncSocket(format!("failed to get metadata: {e}")))?;

    if !metadata.file_type().is_socket() {
        return Err(CliValidationError::InvalidSyncSocket(
            "sync socket is not a unix domain socket".to_string(),
        ));
    }

    Ok(path)
}

fn validate_app_id(id: &str) -> Result<AppId, CliValidationError> {
    if id.is_empty() {
        return Err(CliValidationError::EmptyAppId);
    }

    if id.len() > 200 {
        return Err(CliValidationError::AppIdTooLong);
    }

    // see: https://www.freedesktop.org/software/systemd/man/latest/systemd.unit.html
    // app_id will be used as part of the systemd transient unit name
    if !id
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '-' | '_' | '.'))
    {
        return Err(CliValidationError::InvalidAppIdChar);
    }

    Ok(AppId(id.to_owned()))
}

fn validate_env(env: &str) -> Result<EnvVar, CliValidationError> {
    let eq_idx = env
        .find('=')
        .ok_or_else(|| CliValidationError::InvalidEnvFormat(env.to_owned()))?;
    if eq_idx == 0 {
        return Err(CliValidationError::EmptyKey);
    }

    let key = &env[..eq_idx];
    if matches!(key, "WAYLAND_SOCKET" | "WAYLAND_DISPLAY") {
        return Err(CliValidationError::PreservedKey(key.to_owned()));
    }

    // see: https://pubs.opengroup.org/onlinepubs/9799919799/
    // eq_idx > 0 verified above, so key is non-empty
    let first = key.chars().next().expect("key is non-empty: eq_idx > 0");
    if !first.is_ascii_alphabetic() && first != '_' {
        return Err(CliValidationError::KeyStartsWithInvalid(key.to_owned()));
    }

    if !key.chars().skip(1).all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return Err(CliValidationError::KeyContainsInvalid(key.to_owned()));
    }

    Ok(EnvVar {
        raw: env.to_owned(),
        eq_idx,
    })
}

/// Parses the command-line arguments
#[must_use]
pub fn parse_args() -> Cli {
    Cli::parse()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn unique_test_dir() -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "wsexec_cli_test_{}",
            TEST_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn validate_sync_socket_should_reject_relative_path() {
        let err = validate_sync_socket("relative/path.sock").unwrap_err();
        assert!(matches!(err, CliValidationError::InvalidSyncSocket(_)));
    }

    #[test]
    fn validate_sync_socket_should_reject_nonexistent_path() {
        let dir = unique_test_dir();
        let err = validate_sync_socket(dir.join("nonexistent.sock").to_str().unwrap()).unwrap_err();
        assert!(matches!(err, CliValidationError::InvalidSyncSocket(_)));
    }

    #[test]
    fn validate_sync_socket_should_reject_regular_file() {
        let dir = unique_test_dir();
        let file_path = dir.join("not_a_socket");
        fs::write(&file_path, b"not a socket").unwrap();

        let err = validate_sync_socket(file_path.to_str().unwrap()).unwrap_err();
        assert!(
            matches!(err, CliValidationError::InvalidSyncSocket(msg) if msg.contains("is not a unix domain socket"))
        );
    }

    #[test]
    fn validate_sync_socket_should_accept_valid_socket() {
        let dir = unique_test_dir();
        let sock_path = dir.join("test.sock");
        let _listener = UnixListener::bind(&sock_path).unwrap();

        let result = validate_sync_socket(sock_path.to_str().unwrap());
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), sock_path);
    }

    #[test]
    fn validate_app_id_should_reject_empty() {
        assert!(validate_app_id("").is_err());
    }

    #[test]
    fn validate_app_id_should_reject_too_long() {
        assert!(validate_app_id(&"a".repeat(201)).is_err());
    }

    #[test]
    fn validate_app_id_should_accept_max_length() {
        let id = "a".repeat(200);
        assert!(validate_app_id(&id).is_ok());
        assert_eq!(validate_app_id(&id).unwrap().as_ref(), id);
    }

    #[test]
    fn validate_app_id_should_accept_single_char() {
        assert!(validate_app_id("x").is_ok());
    }

    #[test]
    fn validate_app_id_should_accept_valid_id() {
        let app_id = validate_app_id("com.example.app").unwrap();
        assert_eq!(app_id.as_ref(), "com.example.app");
    }

    #[test]
    fn validate_app_id_should_accept_all_valid_chars() {
        assert!(validate_app_id("org.example_1.2:3-4-5").is_ok());
    }

    #[test]
    fn validate_app_id_should_reject_slash() {
        assert!(validate_app_id("com/example").is_err());
    }

    #[test]
    fn validate_app_id_should_reject_whitespace() {
        assert!(validate_app_id("com example").is_err());
    }

    #[test]
    fn validate_app_id_should_reject_unicode() {
        assert!(validate_app_id("café").is_err());
    }

    #[test]
    fn validate_env_should_reject_missing_equal() {
        assert!(validate_env("KEYVALUE").is_err());
    }

    #[test]
    fn validate_env_should_reject_empty_key() {
        assert!(validate_env("=VALUE").is_err());
    }

    #[test]
    fn validate_env_should_reject_preserved_wayland_socket() {
        assert!(validate_env("WAYLAND_SOCKET=/run/wayland-0").is_err());
    }

    #[test]
    fn validate_env_should_reject_preserved_wayland_display() {
        assert!(validate_env("WAYLAND_DISPLAY=:0").is_err());
    }

    #[test]
    fn validate_env_should_accept_standard_key_value() {
        assert!(validate_env("MY_VAR=123").is_ok());
    }

    #[test]
    fn validate_env_should_accept_empty_value() {
        assert!(validate_env("KEY=").is_ok());
    }

    #[test]
    fn validate_env_should_accept_multiple_equals_in_value() {
        assert!(validate_env("KEY=val1=val2").is_ok());
    }

    #[test]
    fn validate_env_should_accept_single_char_key() {
        assert!(validate_env("K=value").is_ok());
    }

    #[test]
    fn validate_env_should_reject_number_start_key() {
        assert!(validate_env("1KEY=value").is_err());
    }

    #[test]
    fn validate_env_should_reject_dot_in_key() {
        assert!(validate_env("a.b=c").is_err());
    }

    #[test]
    fn validate_env_should_reject_hyphen_in_key() {
        assert!(validate_env("MY-KEY=value").is_err());
    }

    #[test]
    fn validate_env_should_accept_underscore_start_key() {
        assert!(validate_env("_KEY=value").is_ok());
    }

    #[test]
    fn validate_env_should_reject_pure_number_key() {
        assert!(validate_env("123=value").is_err());
    }

    #[test]
    fn app_id_display_should_output_inner_string() {
        let app_id = AppId("com.example.app".to_owned());
        assert_eq!(app_id.to_string(), "com.example.app");
    }

    #[test]
    fn env_var_as_ref_should_provide_str_slice() {
        let env = validate_env("MY_VAR=123").unwrap();
        assert_eq!(env.as_ref(), "MY_VAR=123");
    }

    #[test]
    fn env_var_display_should_output_original_format() {
        let env = validate_env("MY_VAR=123").unwrap();
        assert_eq!(env.to_string(), "MY_VAR=123");
    }

    #[test]
    fn env_var_key_should_return_key_part() {
        let env = validate_env("MY_VAR=123").unwrap();
        assert_eq!(env.key(), "MY_VAR");
    }

    #[test]
    fn env_var_value_should_return_value_part() {
        let env = validate_env("MY_VAR=123").unwrap();
        assert_eq!(env.value(), "123");
    }

    #[test]
    fn env_var_value_should_handle_empty_value() {
        let env = validate_env("KEY=").unwrap();
        assert_eq!(env.value(), "");
    }

    #[test]
    fn env_var_value_should_handle_multiple_equals() {
        let env = validate_env("KEY=val1=val2").unwrap();
        assert_eq!(env.key(), "KEY");
        assert_eq!(env.value(), "val1=val2");
    }

    #[test]
    fn app_id_partial_eq_should_compare_by_inner_value() {
        let a = AppId("com.example.a".to_owned());
        let b = AppId("com.example.a".to_owned());
        let c = AppId("com.example.b".to_owned());
        assert_eq!(a, b);
        assert_ne!(a, c);
    }
}
