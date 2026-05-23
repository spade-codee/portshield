//! Resolve the client config path.
//!
//! `~/.portshield/config.toml` on Unix; `%USERPROFILE%\.portshield\config.toml`
//! on Windows. Honors `PORTSHIELD_CONFIG` for tests and ad-hoc
//! reconfiguration without writing to the real dotfile.
//!
//! Hand-rolled rather than pulling `dirs` into the workspace: this is
//! the only place we need a home directory, and the `HOME` /
//! `USERPROFILE` lookup is one stdlib call.

use std::path::PathBuf;

use anyhow::{anyhow, Result};

/// Environment variable that overrides the default location.
pub const CONFIG_ENV: &str = "PORTSHIELD_CONFIG";

/// Resolve the config path, honoring [`CONFIG_ENV`] first.
///
/// Returns an error only if neither the env var nor the home directory
/// is available — practically, that means the test environment scrubs
/// both, in which case we want a precise message rather than a panic.
pub fn resolve() -> Result<PathBuf> {
    if let Ok(p) = std::env::var(CONFIG_ENV) {
        return Ok(PathBuf::from(p));
    }
    let home = home_dir().ok_or_else(|| {
        anyhow!(
            "could not locate home directory (set HOME, USERPROFILE, or PORTSHIELD_CONFIG)"
        )
    })?;
    Ok(home.join(".portshield").join("config.toml"))
}

/// Platform-appropriate home-directory lookup. `None` when the
/// platform variable is unset.
fn home_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        std::env::var_os("USERPROFILE").map(PathBuf::from)
    }
    #[cfg(not(windows))]
    {
        std::env::var_os("HOME").map(PathBuf::from)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // The env-var tests serialize to avoid stomping on each other when
    // run in parallel (`cargo test` runs tests concurrently and they
    // share one process env).
    static ENV_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn with_env<F: FnOnce()>(setup: &[(&str, Option<&str>)], body: F) {
        let _g = ENV_MUTEX.lock().unwrap();
        // Save + clear, run body, restore.
        let prev: Vec<_> = setup
            .iter()
            .map(|(k, _)| (k.to_string(), std::env::var(k).ok()))
            .collect();
        for (k, v) in setup {
            match v {
                Some(value) => std::env::set_var(k, value),
                None => std::env::remove_var(k),
            }
        }
        body();
        for (k, v) in prev {
            match v {
                Some(value) => std::env::set_var(&k, value),
                None => std::env::remove_var(&k),
            }
        }
    }

    #[test]
    fn env_var_takes_precedence() {
        with_env(&[(CONFIG_ENV, Some("/tmp/portshield-test.toml"))], || {
            assert_eq!(
                resolve().unwrap(),
                PathBuf::from("/tmp/portshield-test.toml")
            );
        });
    }

    #[test]
    fn falls_back_to_home_when_env_unset() {
        with_env(
            &[
                (CONFIG_ENV, None),
                #[cfg(not(windows))]
                ("HOME", Some("/home/test-user")),
                #[cfg(windows)]
                ("USERPROFILE", Some(r"C:\Users\test-user")),
            ],
            || {
                let p = resolve().unwrap();
                assert!(p.ends_with(".portshield/config.toml"));
            },
        );
    }

    #[test]
    fn errors_when_neither_env_nor_home_is_available() {
        with_env(
            &[
                (CONFIG_ENV, None),
                #[cfg(not(windows))]
                ("HOME", None),
                #[cfg(windows)]
                ("USERPROFILE", None),
            ],
            || {
                let err = resolve().expect_err("must error without HOME");
                let s = err.to_string();
                assert!(
                    s.contains("home") || s.contains("HOME"),
                    "unhelpful error: {s}"
                );
            },
        );
    }
}
