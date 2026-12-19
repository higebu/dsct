use std::fs;
use std::path::{Path, PathBuf};

#[test]
fn source_does_not_allow_unused_mut() {
    let src = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut hits = Vec::new();
    collect_allows(&src, &mut hits);
    assert!(
        hits.is_empty(),
        "remove #[allow(unused_mut)] and bind mut only in the cfg branch that mutates: {hits:?}"
    );
}

fn collect_allows(dir: &Path, hits: &mut Vec<String>) {
    let entries = fs::read_dir(dir).unwrap_or_else(|err| {
        panic!("read {}: {err}", dir.display());
    });
    for entry in entries {
        let entry = entry.unwrap_or_else(|err| panic!("read dir entry: {err}"));
        let path = entry.path();
        if path.is_dir() {
            collect_allows(&path, hits);
            continue;
        }
        if path.extension().and_then(|ext| ext.to_str()) != Some("rs") {
            continue;
        }
        let text = fs::read_to_string(&path).unwrap_or_else(|err| {
            panic!("read {}: {err}", path.display());
        });
        if text.contains("allow(unused_mut)") {
            hits.push(path.display().to_string());
        }
    }
}
