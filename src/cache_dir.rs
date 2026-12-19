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
    fn from_env_matches_resolve_of_the_current_environment() {
        let dsct_cache_dir = std::env::var("DSCT_CACHE_DIR").ok();
        let xdg_cache_home = std::env::var("XDG_CACHE_HOME").ok();
        let home = std::env::var("HOME").ok();
        assert_eq!(
            from_env(),
            resolve(
                dsct_cache_dir.as_deref(),
                xdg_cache_home.as_deref(),
                home.as_deref(),
            )
        );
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
    fn only_this_module_reads_dsct_cache_dir() {
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut offenders = Vec::new();
        visit_rs(&src, &mut |path, text| {
            if path.ends_with("cache_dir.rs") {
                return;
            }
            if text.contains("env::var(\"DSCT_CACHE_DIR\")") {
                offenders.push(path.display().to_string());
            }
        });
        assert!(
            offenders.is_empty(),
            "read DSCT_CACHE_DIR through crate::cache_dir::from_env: {offenders:?}"
        );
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
