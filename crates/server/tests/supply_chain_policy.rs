use std::fs;
use std::path::{Path, PathBuf};

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .to_path_buf()
}

#[test]
fn repo_policy_no_license_and_no_wildcard_dependencies() {
    let root = workspace_root();

    for forbidden in [
        "LICENSE",
        "LICENSE.md",
        "LICENSE.txt",
        "COPYING",
        "COPYING.md",
    ] {
        assert!(
            !root.join(forbidden).exists(),
            "Workspace must not contain license file `{forbidden}` per repository policy"
        );
    }

    let manifests = [
        root.join("Cargo.toml"),
        root.join("crates/proto/Cargo.toml"),
        root.join("crates/crypto/Cargo.toml"),
        root.join("crates/server/Cargo.toml"),
        root.join("crates/client-core/Cargo.toml"),
        root.join("crates/client/Cargo.toml"),
        root.join("fuzz/Cargo.toml"),
    ];
    for path in manifests {
        let content = fs::read_to_string(&path).expect("read manifest Cargo.toml");
        for (idx, line) in content.lines().enumerate() {
            let trimmed = line.split('#').next().unwrap_or("").trim();
            assert!(
                !trimmed.contains("= \"*\""),
                "Wildcard version dependency `*` forbidden in {}:{}",
                path.display(),
                idx + 1
            );
        }
    }
}
