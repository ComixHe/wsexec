use std::fmt;
use std::ops::Deref;

use clap::{ArgAction, Parser};
use thiserror::Error;

/// A validated Wayland application ID.
///
/// Guaranteed to be non-empty, ≤200 bytes,
/// and contain only ASCII alphanumeric, `:` `-` `_` `.` `\\` characters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppId(String);

impl Deref for AppId {
    type Target = str;

    fn deref(&self) -> &str {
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
pub struct EnvVar(String);

impl Deref for EnvVar {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for EnvVar {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

#[derive(Debug, Error)]
enum CliValidationError {
    #[error("app_id could not be empty")]
    EmptyAppId,
    #[error("app_id is too long (max 200)")]
    AppIdTooLong,
    #[error("app_id contains invalid character, only allows ASCII letters, digits, ':', '-', '_', '.', and '\\'")]
    InvalidAppIdChar,
    #[error("invalid KEY=VALUE format: {0}")]
    InvalidEnvFormat(String),
    #[error("KEY couldn't be empty")]
    EmptyKey,
    #[error("'{0}' is preserved env")]
    PreservedKey(String),
    #[error("invalid KEY: '{0}' starts with number or special character")]
    KeyStartsWithInvalid(String),
    #[error("invalid KEY: '{0}' contains invalid characters — only ASCII letters, digits, and underscore allowed")]
    KeyContainsInvalid(String),
}

#[derive(Parser, Debug)]
#[command(
    name = "wsexec",
    author = "Yuming He <ComixHe1895@outlook.com>",
    version,
    about = "Wayland Security Context Executor via Systemd"
)]
pub struct Cli {
    /// Specify the Wayland App ID of the sandboxed application
    #[arg(short, long, value_name = "ID", required = true, value_parser = validate_app_id)]
    pub app_id: AppId,

    /// Enable network isolation to restrict the sandboxed application from accessing the network
    #[arg(short, long, action = ArgAction::SetTrue)]
    pub no_network: bool,

    /// Inject environment variables into the sandboxed process (format: KEY=VALUE). Can be specified multiple times
    #[arg(short, long, value_name = "KEY=VALUE", action = ArgAction::Append, value_parser = validate_env)]
    pub env: Vec<EnvVar>,

    /// The command and arguments to execute inside the sandboxed environment (must be specified after '--')
    #[arg(last = true, required = true, value_name = "COMMAND")]
    pub command: Vec<String>,
}

fn validate_app_id(id: &str) -> Result<AppId, CliValidationError> {
    if id.is_empty() {
        return Err(CliValidationError::EmptyAppId);
    }

    if id.len() > 200 {
        return Err(CliValidationError::AppIdTooLong);
    }

    // see: https://www.freedesktop.org/software/systemd/man/latest/systemd.unit.html#Description
    if !id
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '-' | '_' | '.' | '\\'))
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
    // SAFETY: eq_idx > 0 verified above, so key is non-empty
    let first = key.chars().next().unwrap();
    if !first.is_ascii_alphabetic() && first != '_' {
        return Err(CliValidationError::KeyStartsWithInvalid(key.to_owned()));
    }

    if !key[1..].chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return Err(CliValidationError::KeyContainsInvalid(key.to_owned()));
    }

    Ok(EnvVar(env.to_owned()))
}

/// Parses the command-line arguments
#[must_use]
pub fn parse_args() -> Cli {
    Cli::parse()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_app_id_should_reject_empty() {
        assert!(validate_app_id("").is_err());
    }

    #[test]
    fn validate_app_id_should_reject_too_long() {
        let long_id = "a".repeat(201);
        assert!(validate_app_id(&long_id).is_err());
    }

    #[test]
    fn validate_app_id_should_accept_valid_id() {
        assert!(validate_app_id("com.example.app").is_ok());
        let app_id = validate_app_id("com.example.app").unwrap();
        assert_eq!(&*app_id, "com.example.app");
    }

    #[test]
    fn validate_app_id_should_accept_id_with_special_chars() {
        assert!(validate_app_id("org.example_1.2:3\\4").is_ok());
        let app_id = validate_app_id("org.example_1.2:3\\4").unwrap();
        assert_eq!(&*app_id, "org.example_1.2:3\\4");
    }

    #[test]
    fn validate_app_id_should_reject_invalid_chars() {
        assert!(validate_app_id("com/example").is_err());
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
    fn validate_env_should_accept_valid_key_value() {
        assert!(validate_env("MY_VAR=123").is_ok());
    }

    #[test]
    fn validate_env_should_reject_key_starting_with_number() {
        assert!(validate_env("1KEY=value").is_err());
    }

    #[test]
    fn validate_env_should_reject_key_with_special_chars() {
        assert!(validate_env("MY-KEY=value").is_err());
    }

    #[test]
    fn validate_env_should_accept_underscore_start_key() {
        assert!(validate_env("_KEY=value").is_ok());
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
    fn app_id_display_should_output_inner_string() {
        let app_id = AppId("com.example.app".to_owned());
        assert_eq!(app_id.to_string(), "com.example.app");
    }

    #[test]
    fn env_var_deref_should_provide_str_slice() {
        let env = EnvVar("MY_VAR=123".to_owned());
        assert_eq!(&*env, "MY_VAR=123");
    }

    #[test]
    fn env_var_display_should_output_original_format() {
        let env = EnvVar("MY_VAR=123".to_owned());
        assert_eq!(env.to_string(), "MY_VAR=123");
    }

    #[test]
    fn app_id_partial_eq_should_compare_by_inner_value() {
        let a = AppId("com.example.a".to_owned());
        let b = AppId("com.example.a".to_owned());
        let c = AppId("com.example.b".to_owned());
        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn cli_should_parse_with_minimal_args() {
        let cli = Cli::try_parse_from(["wsexec", "--app-id", "com.example.app", "--", "echo", "hello"])
            .expect("should parse successfully");
        assert_eq!(&*cli.app_id, "com.example.app");
        assert!(!cli.no_network);
        assert!(cli.env.is_empty());
        assert_eq!(cli.command, vec!["echo", "hello"]);
    }

    #[test]
    fn cli_should_parse_with_no_network_flag() {
        let cli = Cli::try_parse_from(["wsexec", "--app-id", "com.example.app", "--no-network", "--", "true"])
            .expect("should parse successfully");
        assert!(cli.no_network);
    }

    #[test]
    fn cli_should_parse_with_env_vars() {
        let cli = Cli::try_parse_from([
            "wsexec",
            "--app-id",
            "com.example.app",
            "-e",
            "FOO=bar",
            "-e",
            "BAZ=qux",
            "--",
            "env",
        ])
        .expect("should parse successfully");
        assert_eq!(cli.env.len(), 2);
        assert_eq!(&*cli.env[0], "FOO=bar");
        assert_eq!(&*cli.env[1], "BAZ=qux");
    }

    #[test]
    fn cli_should_reject_invalid_app_id() {
        let result = Cli::try_parse_from(["wsexec", "--app-id", "", "--", "true"]);
        assert!(result.is_err());
    }

    #[test]
    fn cli_should_reject_invalid_env() {
        let result = Cli::try_parse_from(["wsexec", "--app-id", "com.example.app", "-e", "INVALID", "--", "true"]);
        assert!(result.is_err());
    }

    #[test]
    fn cli_should_reject_preserved_env() {
        let result = Cli::try_parse_from([
            "wsexec",
            "--app-id",
            "com.example.app",
            "-e",
            "WAYLAND_SOCKET=/run/wayland-0",
            "--",
            "true",
        ]);
        assert!(result.is_err());
    }
}
