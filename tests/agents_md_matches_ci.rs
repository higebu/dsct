use std::fs;
use std::path::PathBuf;

#[test]
fn agents_md_lists_ci_check_commands() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let ci = fs::read_to_string(root.join(".github/workflows/ci.yml")).expect("read ci.yml");
    let agents = fs::read_to_string(root.join("AGENTS.md")).expect("read AGENTS.md");
    let missing: Vec<String> = ci_check_commands(&ci)
        .into_iter()
        .filter(|command| !agents.contains(command))
        .collect();
    assert!(
        missing.is_empty(),
        "AGENTS.md must list the same check commands as .github/workflows/ci.yml: {missing:?}"
    );
}

#[test]
fn justfile_lists_ci_check_commands() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let ci = fs::read_to_string(root.join(".github/workflows/ci.yml")).expect("read ci.yml");
    let justfile = fs::read_to_string(root.join("justfile")).expect("read justfile");
    let missing: Vec<String> = ci_check_commands(&ci)
        .into_iter()
        .filter(|command| !justfile.contains(command))
        .collect();
    assert!(
        missing.is_empty(),
        "justfile must list the same check commands as .github/workflows/ci.yml: {missing:?}"
    );
}

fn ci_check_commands(ci: &str) -> Vec<String> {
    ci.lines()
        .filter_map(|line| line.trim().strip_prefix("- run: "))
        .filter(|command| {
            (command.starts_with("cargo ") || command.starts_with("taplo "))
                && !command.starts_with("cargo llvm-cov")
        })
        .map(str::to_string)
        .collect()
}
