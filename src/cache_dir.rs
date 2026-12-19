//! Per-user cache directory shared by the SQLite index and the session/TUI.

use std::path::PathBuf;

/// Resolve the cache directory from explicit values, without reading the
/// process environment.
///
/// Resolution order: `dsct_cache_dir` as given, else `xdg_cache_home/dsct`,
/// else `home/.cache/dsct`. An empty string is treated as unset, so a
/// variable set to `""` does not relocate the cache to the process's current
/// directory. Returns `None` when none of the inputs can be used.
pub fn resolve(
    dsct_cache_dir: Option<&str>,
    xdg_cache_home: Option<&str>,
    home: Option<&str>,
) -> Option<PathBuf> {
    if let Some(dir) = dsct_cache_dir.filter(|s| !s.is_empty()) {
        return Some(PathBuf::from(dir));
    }
    if let Some(dir) = xdg_cache_home.filter(|s| !s.is_empty()) {
        return Some(PathBuf::from(dir).join("dsct"));
    }
    if let Some(home) = home.filter(|s| !s.is_empty()) {
        return Some(PathBuf::from(home).join(".cache").join("dsct"));
    }
    None
}

/// The per-user cache directory, derived from the process environment.
///
/// Resolution order: `$DSCT_CACHE_DIR`, else `$XDG_CACHE_HOME/dsct`, else
/// `$HOME/.cache/dsct`.
pub fn from_env() -> Option<PathBuf> {
    let dsct_cache_dir = std::env::var("DSCT_CACHE_DIR").ok();
    let xdg_cache_home = std::env::var("XDG_CACHE_HOME").ok();
    let home = std::env::var("HOME").ok();
    resolve(
        dsct_cache_dir.as_deref(),
        xdg_cache_home.as_deref(),
        home.as_deref(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefers_dsct_cache_dir() {
        assert_eq!(
            resolve(Some("/custom/cache"), Some("/xdg/cache"), Some("/home/u")),
            Some(PathBuf::from("/custom/cache"))
        );
    }

    #[test]
    fn falls_back_to_xdg_cache_home() {
        assert_eq!(
            resolve(None, Some("/xdg/cache"), Some("/home/u")),
            Some(PathBuf::from("/xdg/cache/dsct"))
        );
    }

    #[test]
    fn falls_back_to_home() {
        assert_eq!(
            resolve(None, None, Some("/home/u")),
            Some(PathBuf::from("/home/u/.cache/dsct"))
        );
    }

    #[test]
    fn none_when_nothing_set() {
        assert_eq!(resolve(None, None, None), None);
    }

    #[test]
    fn treats_empty_string_as_unset() {
        assert_eq!(
            resolve(Some(""), Some(""), Some("/home/u")),
            Some(PathBuf::from("/home/u/.cache/dsct"))
        );
        assert_eq!(resolve(Some(""), Some(""), Some("")), None);
    }

    #[test]
    fn only_this_module_reads_cache_dir_environment() {
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let offenders = cache_dir_environment_offenders(&src);
        assert!(
            offenders.is_empty(),
            "read cache directory environment through crate::cache_dir::from_env: {offenders:?}"
        );
    }

    fn cache_dir_environment_offenders(src: &std::path::Path) -> Vec<String> {
        let mut offenders = Vec::new();
        visit_rs(src, &mut |path, text| {
            if reads_cache_dir_environment(path, text) {
                offenders.push(path.display().to_string());
            }
        });
        offenders
    }

    #[test]
    fn names_a_file_that_reads_dsct_cache_dir() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("session.rs");
        std::fs::write(&path, "let dir = std::env::var(\"DSCT_CACHE_DIR\");\n").unwrap();
        let offenders = cache_dir_environment_offenders(dir.path());
        assert_eq!(offenders, vec![path.display().to_string()]);
    }

    fn reads_cache_dir_environment(path: &std::path::Path, text: &str) -> bool {
        if path.ends_with("cache_dir.rs") {
            return false;
        }
        if text.contains("env::var(\"DSCT_CACHE_DIR\")") {
            return true;
        }
        if path.ends_with("tui/state.rs") {
            return false;
        }
        text.contains("env::var(\"XDG_CACHE_HOME\")")
    }

    #[test]
    fn reports_a_second_dsct_cache_dir_reader() {
        assert!(reads_cache_dir_environment(
            std::path::Path::new("src/session/mod.rs"),
            "let dir = std::env::var(\"DSCT_CACHE_DIR\");"
        ));
    }

    #[test]
    fn reports_a_second_xdg_cache_home_reader() {
        assert!(reads_cache_dir_environment(
            std::path::Path::new("src/session/mod.rs"),
            "let dir = std::env::var(\"XDG_CACHE_HOME\");"
        ));
    }

    #[test]
    fn allows_tui_history_to_read_xdg_cache_home() {
        assert!(!reads_cache_dir_environment(
            std::path::Path::new("src/tui/state.rs"),
            "let dir = std::env::var(\"XDG_CACHE_HOME\");"
        ));
    }

    fn visit_rs(dir: &std::path::Path, f: &mut impl FnMut(&std::path::Path, &str)) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                visit_rs(&path, f);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                let text = std::fs::read_to_string(&path).unwrap();
                f(&path, &text);
            }
        }
    }
}
