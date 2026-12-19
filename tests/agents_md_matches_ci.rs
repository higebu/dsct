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

#[test]
fn parser_reads_cargo_commands_inside_multiline_run_blocks() {
    let ci = r#"
      - run: |
          feats=default
          cargo clippy --all-targets --no-default-features --features "$feats" -- -D warnings
      - run: cargo fmt -- --check
"#;
    assert_eq!(
        ci_check_commands(ci),
        vec![
            "cargo clippy --all-targets --no-default-features --features \"$feats\" -- -D warnings"
                .to_string(),
            "cargo fmt -- --check".to_string(),
        ]
    );
}

fn ci_check_commands(ci: &str) -> Vec<String> {
    let mut commands = Vec::new();
    let mut lines = ci.lines().peekable();
    while let Some(line) = lines.next() {
        let Some(rest) = line.trim().strip_prefix("- run: ") else {
            continue;
        };
        if is_block_scalar(rest) {
            let run_indent = indent_of(line);
            while let Some(next) = lines.peek() {
                if next.trim().is_empty() {
                    lines.next();
                    continue;
                }
                if indent_of(next) <= run_indent {
                    break;
                }
                let command = next.trim();
                if is_check_command(command) {
                    commands.push(command.to_string());
                }
                lines.next();
            }
            continue;
        }
        if is_check_command(rest) {
            commands.push(rest.to_string());
        }
    }
    commands
}

fn is_check_command(command: &str) -> bool {
    (command.starts_with("cargo ") || command.starts_with("taplo "))
        && !command.starts_with("cargo llvm-cov")
}

fn is_block_scalar(rest: &str) -> bool {
    matches!(rest, "|" | "|-" | "|+" | ">" | ">-" | ">+")
}

fn indent_of(line: &str) -> usize {
    line.len() - line.trim_start().len()
}
