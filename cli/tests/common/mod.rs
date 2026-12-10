//! Service mocks for the tests that run `image/start.sh`.
//!
//! `start.sh` runs its services with only the variables `gmcli start-env`
//! keeps, so a mock cannot take its test settings from the environment.
//! Each mock sources a `test-env` file written beside it instead.

use std::fmt::Write as _;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

/// Write an executable mock at `path` that loads `test-env` from its own
/// directory before running `body` (which starts with a shebang line).
///
/// # Panics
/// Panics when `body` has no shebang line or the file cannot be written.
pub fn executable(path: &Path, body: &str) {
    let (shebang, rest) = body.split_once('\n').expect("mock has a shebang line");
    let body = format!("{shebang}\n. \"${{0%/*}}/test-env\"\n{rest}");
    fs::write(path, body).expect("write mock executable");
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))
        .expect("make mock executable runnable");
}

/// Write the settings the mocks in `bin` export.
///
/// # Panics
/// Panics when a value holds a single quote or the file cannot be written.
pub fn write_test_env(bin: &Path, vars: &[(&str, String)]) {
    let mut body = String::new();
    for (name, value) in vars {
        assert!(
            !value.contains('\''),
            "test setting {name} must not hold a quote"
        );
        writeln!(body, "export {name}='{value}'").expect("format a test setting");
    }
    fs::write(bin.join("test-env"), body).expect("write mock settings");
}
