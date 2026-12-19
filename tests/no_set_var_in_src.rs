use std::fs;
use std::path::{Path, PathBuf};

#[test]
fn source_does_not_set_process_environment() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut hits = Vec::new();
    visit(&root, &mut hits);
    assert!(
        hits.is_empty(),
        "src/ must not call env::set_var or env::remove_var; pass values instead: {hits:?}"
    );
}

fn visit(dir: &Path, hits: &mut Vec<String>) {
    for entry in fs::read_dir(dir).expect("read src dir") {
        let entry = entry.expect("dir entry");
        let path = entry.path();
        if path.is_dir() {
            visit(&path, hits);
            continue;
        }
        if path.extension().and_then(|ext| ext.to_str()) != Some("rs") {
            continue;
        }
        let text = fs::read_to_string(&path).expect("read source");
        for (idx, line) in text.lines().enumerate() {
            if line.contains("set_var(") || line.contains("remove_var(") {
                hits.push(format!("{}:{}", path.display(), idx + 1));
            }
        }
    }
}
