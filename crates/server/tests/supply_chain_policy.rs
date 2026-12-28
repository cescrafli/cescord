use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .to_path_buf()
}

#[derive(Debug, Clone)]
enum TomlVal {
    Str(String),
    Bool(bool),
    Arr(Vec<TomlVal>),
    InlineTable(BTreeMap<String, TomlVal>),
    Other,
}

impl TomlVal {
    fn as_str(&self) -> Option<&str> {
        match self {
            TomlVal::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }
    fn as_bool(&self) -> Option<bool> {
        match self {
            TomlVal::Bool(b) => Some(*b),
            _ => None,
        }
    }
    fn as_arr(&self) -> Option<&[TomlVal]> {
        match self {
            TomlVal::Arr(a) => Some(a.as_slice()),
            _ => None,
        }
    }
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_dq = false;
    let mut in_sq = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if in_dq {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_dq = false;
            }
        } else if in_sq {
            if ch == '\'' {
                in_sq = false;
            }
        } else {
            match ch {
                '"' => in_dq = true,
                '\'' => in_sq = true,
                '#' => return &line[..idx],
                _ => {}
            }
        }
    }
    line
}

fn split_top_level(input: &str, sep: char) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut depth_br = 0i32;
    let mut depth_cb = 0i32;
    let mut in_dq = false;
    let mut in_sq = false;
    let mut escaped = false;
    for (idx, ch) in input.char_indices() {
        if in_dq {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_dq = false;
            }
            continue;
        }
        if in_sq {
            if ch == '\'' {
                in_sq = false;
            }
            continue;
        }
        match ch {
            '"' => in_dq = true,
            '\'' => in_sq = true,
            '[' => depth_br += 1,
            ']' => depth_br -= 1,
            '{' => depth_cb += 1,
            '}' => depth_cb -= 1,
            c if c == sep && depth_br == 0 && depth_cb == 0 => {
                out.push(&input[start..idx]);
                start = idx + ch.len_utf8();
            }
            _ => {}
        }
    }
    out.push(&input[start..]);
    out
}

fn parse_toml_val(raw: &str) -> TomlVal {
    let s = raw.trim();
    if let Some(inner) = s.strip_prefix('"').and_then(|r| r.strip_suffix('"')) {
        return TomlVal::Str(inner.replace("\\\"", "\"").replace("\\\\", "\\"));
    }
    if let Some(inner) = s.strip_prefix('\'').and_then(|r| r.strip_suffix('\'')) {
        return TomlVal::Str(inner.to_string());
    }
    if s == "true" {
        return TomlVal::Bool(true);
    }
    if s == "false" {
        return TomlVal::Bool(false);
    }
    if let Some(inner) = s.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
        let items = split_top_level(inner, ',')
            .into_iter()
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .map(parse_toml_val)
            .collect();
        return TomlVal::Arr(items);
    }
    if let Some(inner) = s.strip_prefix('{').and_then(|r| r.strip_suffix('}')) {
        let mut map = BTreeMap::new();
        for entry in split_top_level(inner, ',') {
            let e = entry.trim();
            if e.is_empty() {
                continue;
            }
            if let Some((k, v)) = e.split_once('=') {
                map.insert(k.trim().trim_matches('"').to_string(), parse_toml_val(v));
            }
        }
        return TomlVal::InlineTable(map);
    }
    TomlVal::Other
}

fn parse_toml_sections(content: &str) -> BTreeMap<String, BTreeMap<String, TomlVal>> {
    let mut sections: BTreeMap<String, BTreeMap<String, TomlVal>> = BTreeMap::new();
    let mut cur = String::new();
    let mut lines = content.lines().peekable();
    while let Some(raw_line) = lines.next() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if let Some(header) = line.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
            cur = header.trim().to_string();
            sections.entry(cur.clone()).or_default();
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let mut val_buf = v.trim().to_string();
            let mut open_br = val_buf.chars().filter(|&c| c == '[').count() as i32
                - val_buf.chars().filter(|&c| c == ']').count() as i32;
            while open_br > 0 {
                let Some(next_raw) = lines.next() else {
                    break;
                };
                let next_clean = strip_toml_comment(next_raw).trim();
                open_br += next_clean.chars().filter(|&c| c == '[').count() as i32
                    - next_clean.chars().filter(|&c| c == ']').count() as i32;
                val_buf.push(' ');
                val_buf.push_str(next_clean);
            }
            sections
                .entry(cur.clone())
                .or_default()
                .insert(k.trim().to_string(), parse_toml_val(&val_buf));
        }
    }
    sections
}

const CRATES_IO_SOURCE: &str = "registry+https://github.com/rust-lang/crates.io-index";

struct LockPkgInfo {
    name: String,
    version: String,
    checksum: Option<String>,
    dependencies: Vec<String>,
}

fn parse_lockfile_packages(label: &str, content: &str) -> BTreeMap<(String, String), LockPkgInfo> {
    let mut map = BTreeMap::new();
    let mut cur_name: Option<String> = None;
    let mut cur_ver: Option<String> = None;
    let mut cur_source: Option<String> = None;
    let mut cur_checksum: Option<String> = None;
    let mut cur_deps: Vec<String> = Vec::new();
    let mut in_deps = false;
    let mut flush = |n: &mut Option<String>,
                     v: &mut Option<String>,
                     s: &mut Option<String>,
                     c: &mut Option<String>,
                     d: &mut Vec<String>| {
        if let (Some(name), Some(ver)) = (n.take(), v.take()) {
            let source = s.take();
            if let Some(ref src) = source {
                assert_eq!(
                    src.as_str(),
                    CRATES_IO_SOURCE,
                    "Unexpected package source in {label} for `{name} {ver}`: {src}"
                );
            }
            let mut parts = ver.split('.');
            let major = parts.next().unwrap_or("0");
            let minor = parts.next().unwrap_or("0");
            let key_slot = if major == "0" {
                format!("{major}.{minor}")
            } else {
                major.to_string()
            };
            let key = (name.clone(), key_slot.clone());
            let prev = map.insert(
                key,
                LockPkgInfo {
                    name: name.clone(),
                    version: ver.clone(),
                    checksum: c.take(),
                    dependencies: std::mem::take(d),
                },
            );
            assert!(
                prev.is_none(),
                "Duplicate lockfile key collision in {label} for `{name}` ({key_slot}): `{ver}` collided with `{}`",
                prev.unwrap().version
            );
        } else {
            s.take();
            c.take();
            d.clear();
        }
    };
    for line in content.lines() {
        let t = line.trim();
        if in_deps {
            if t == "]" {
                in_deps = false;
            } else if let Some(dep_val) = parse_toml_val(t.trim_end_matches(',')).as_str() {
                cur_deps.push(dep_val.to_string());
            }
            continue;
        }
        if t == "[[package]]" {
            flush(
                &mut cur_name,
                &mut cur_ver,
                &mut cur_source,
                &mut cur_checksum,
                &mut cur_deps,
            );
        } else if let Some(rest) = t.strip_prefix("name = ") {
            if let Some(s) = parse_toml_val(rest).as_str() {
                cur_name = Some(s.to_string());
            }
        } else if let Some(rest) = t.strip_prefix("version = ") {
            if let Some(s) = parse_toml_val(rest).as_str() {
                cur_ver = Some(s.to_string());
            }
        } else if let Some(rest) = t.strip_prefix("source = ") {
            if let Some(s) = parse_toml_val(rest).as_str() {
                cur_source = Some(s.to_string());
            }
        } else if let Some(rest) = t.strip_prefix("checksum = ") {
            if let Some(s) = parse_toml_val(rest).as_str() {
                cur_checksum = Some(s.to_string());
            }
        } else if t == "dependencies = [" {
            in_deps = true;
        }
    }
    flush(
        &mut cur_name,
        &mut cur_ver,
        &mut cur_source,
        &mut cur_checksum,
        &mut cur_deps,
    );
    map
}

fn transitive_deps_of(
    root_name: &str,
    pkgs: &BTreeMap<(String, String), LockPkgInfo>,
) -> std::collections::BTreeSet<String> {
    use std::collections::{BTreeSet, VecDeque};

    let mut by_name_ver: BTreeMap<(&str, &str), &LockPkgInfo> = BTreeMap::new();
    let mut by_name: BTreeMap<&str, Vec<&LockPkgInfo>> = BTreeMap::new();
    for info in pkgs.values() {
        by_name_ver.insert((info.name.as_str(), info.version.as_str()), info);
        by_name.entry(info.name.as_str()).or_default().push(info);
    }

    let mut visited_nodes: BTreeSet<(String, String)> = BTreeSet::new();
    let mut visited_names: BTreeSet<String> = BTreeSet::new();
    let mut queue: VecDeque<&LockPkgInfo> = VecDeque::new();
    for start in by_name.get(root_name).into_iter().flatten() {
        visited_nodes.insert((start.name.clone(), start.version.clone()));
        queue.push_back(start);
    }
    assert!(
        !queue.is_empty(),
        "Root package `{root_name}` missing from Cargo.lock"
    );

    while let Some(cur) = queue.pop_front() {
        for dep in &cur.dependencies {
            let mut parts = dep.split_whitespace();
            let Some(dep_name) = parts.next() else {
                continue;
            };
            let dep_ver = parts.next();
            visited_names.insert(dep_name.to_string());
            let targets: Vec<&LockPkgInfo> = match dep_ver {
                Some(ver) => by_name_ver
                    .get(&(dep_name, ver))
                    .copied()
                    .into_iter()
                    .collect(),
                None => by_name.get(dep_name).cloned().unwrap_or_default(),
            };
            for next in targets {
                let node_key = (next.name.clone(), next.version.clone());
                if visited_nodes.insert(node_key) {
                    queue.push_back(next);
                }
            }
        }
    }
    visited_names
}

fn check_pqc_features_in_member_manifest(
    path: &Path,
    parsed: &BTreeMap<String, BTreeMap<String, TomlVal>>,
) {
    for (sec_name, table) in parsed {
        if !is_dependency_table(sec_name) {
            continue;
        }
        for pqc in ["ml-kem", "ml-dsa"] {
            let Some(val) = table.get(pqc) else {
                continue;
            };
            let TomlVal::InlineTable(it) = val else {
                panic!(
                    "`{pqc}` in {} [{sec_name}] must use workspace = true or default-features = false",
                    path.display()
                );
            };
            if it.get("workspace").and_then(TomlVal::as_bool) != Some(true) {
                assert_eq!(
                    it.get("default-features").and_then(TomlVal::as_bool),
                    Some(false),
                    "`{pqc}` in {} [{sec_name}] must set default-features = false",
                    path.display()
                );
            }
            let has_pkcs8 = it
                .get("features")
                .and_then(TomlVal::as_arr)
                .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some("pkcs8")));
            assert!(
                !has_pkcs8,
                "`{pqc}` in {} [{sec_name}] must not enable the pkcs8 feature",
                path.display()
            );
        }
    }
}

fn is_dependency_table(name: &str) -> bool {
    name == "dependencies"
        || name == "dev-dependencies"
        || name == "build-dependencies"
        || name == "workspace.dependencies"
        || name.ends_with(".dependencies")
        || name.ends_with(".dev-dependencies")
        || name.ends_with(".build-dependencies")
}

fn is_dependency_subtable(name: &str) -> bool {
    name.starts_with("dependencies.")
        || name.starts_with("dev-dependencies.")
        || name.starts_with("build-dependencies.")
        || name.starts_with("workspace.dependencies.")
        || name.contains(".dependencies.")
        || name.contains(".dev-dependencies.")
        || name.contains(".build-dependencies.")
}

fn is_dependency_section(name: &str) -> bool {
    is_dependency_table(name) || is_dependency_subtable(name)
}

fn check_manifest_dependency_policies(
    path: &std::path::Path,
    parsed: &BTreeMap<String, BTreeMap<String, TomlVal>>,
) -> Result<(), String> {
    for (sec_name, table) in parsed {
        if is_dependency_subtable(sec_name) {
            if let Some(ver) = table.get("version").and_then(TomlVal::as_str)
                && ver.trim() == "*"
            {
                return Err(format!(
                    "Wildcard version dependency `*` forbidden in {} [{sec_name}]",
                    path.display()
                ));
            }
            if table.contains_key("path")
                && !table
                    .get("version")
                    .and_then(TomlVal::as_str)
                    .is_some_and(|v| !v.is_empty())
            {
                return Err(format!(
                    "Path dependency sub-table without explicit version triggers cargo-deny wildcard error in {} [{sec_name}]",
                    path.display()
                ));
            }
            continue;
        }
        if !is_dependency_table(sec_name) {
            continue;
        }
        for (dep_name, dep_val) in table {
            match dep_val {
                TomlVal::Str(ver) => {
                    if ver.trim() == "*" {
                        return Err(format!(
                            "Wildcard version dependency `*` forbidden for `{dep_name}` in {} [{sec_name}]",
                            path.display()
                        ));
                    }
                }
                TomlVal::InlineTable(it) => {
                    if let Some(ver) = it.get("version").and_then(TomlVal::as_str)
                        && ver.trim() == "*"
                    {
                        return Err(format!(
                            "Wildcard version dependency `*` forbidden for `{dep_name}` in {} [{sec_name}]",
                            path.display()
                        ));
                    }
                    if it.contains_key("path")
                        && !it
                            .get("version")
                            .and_then(TomlVal::as_str)
                            .is_some_and(|v| !v.is_empty())
                    {
                        return Err(format!(
                            "Path dependency `{dep_name}` without explicit version triggers cargo-deny wildcard error in {} [{sec_name}]",
                            path.display()
                        ));
                    }
                }
                _ => {}
            }
        }
    }
    Ok(())
}

#[test]
fn repo_policy_no_license_private_publish_and_no_wildcard_dependencies() {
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

    let root_content = fs::read_to_string(root.join("Cargo.toml")).expect("read root Cargo.toml");
    let root_toml = parse_toml_sections(&root_content);
    let root_publish = root_toml
        .get("workspace.package")
        .and_then(|t| t.get("publish"))
        .and_then(TomlVal::as_bool);
    assert_eq!(
        root_publish,
        Some(false),
        "Root [workspace.package] must set `publish = false` so cargo-deny skips private crate license checks without a LICENSE file"
    );

    let deny_content = fs::read_to_string(root.join("deny.toml")).expect("read deny.toml");
    let deny_toml = parse_toml_sections(&deny_content);
    assert_eq!(
        deny_toml
            .get("bans")
            .and_then(|t| t.get("allow-wildcard-paths"))
            .and_then(TomlVal::as_bool),
        Some(true),
        "deny.toml must set `allow-wildcard-paths = true` under [bans]"
    );

    let members = root_toml
        .get("workspace")
        .and_then(|t| t.get("members"))
        .and_then(TomlVal::as_arr)
        .expect("root [workspace].members array");
    let mut manifests = vec![root.join("Cargo.toml")];
    for m in members {
        let rel = m.as_str().expect("workspace member string");
        manifests.push(root.join(rel).join("Cargo.toml"));
    }
    manifests.push(root.join("fuzz/Cargo.toml"));

    for path in manifests {
        let content = fs::read_to_string(&path).expect("read manifest Cargo.toml");
        let parsed = parse_toml_sections(&content);
        if path != root.join("Cargo.toml") {
            let pkg = parsed.get("package").expect("crate [package] section");
            let is_private = pkg.get("publish").and_then(TomlVal::as_bool) == Some(false)
                || pkg.get("publish.workspace").and_then(TomlVal::as_bool) == Some(true);
            assert!(
                is_private,
                "Crate manifest {} must disable publishing (`publish = false` / `publish.workspace = true`)",
                path.display()
            );
        }
        if let Err(err) = check_manifest_dependency_policies(&path, &parsed) {
            panic!("{err}");
        }
        check_pqc_features_in_member_manifest(&path, &parsed);
    }

    let root_lock = root.join("Cargo.lock");
    let fuzz_lock = root.join("fuzz/Cargo.lock");
    let root_pkgs = parse_lockfile_packages(
        "Cargo.lock",
        &fs::read_to_string(&root_lock).expect("read Cargo.lock"),
    );

    for banned in ["ron", "openssl-sys", "libsqlite3-sys"] {
        assert!(
            !root_pkgs.keys().any(|(name, _)| name == banned),
            "Banned crate `{banned}` must not appear in Cargo.lock"
        );
    }
    // Check both direct root workspace deps and transitive closure of `cescord-server`.
    let srv_closure = transitive_deps_of("cescord-server", &root_pkgs);
    for forbidden_srv_dep in [
        "cpal",
        "image",
        "egui",
        "eframe",
        "tiff",
        "ron",
        "accesskit",
        "openssl-sys",
        "libsqlite3-sys",
    ] {
        assert!(
            !srv_closure.contains(forbidden_srv_dep),
            "cescord-server transitive dependency closure must not contain `{forbidden_srv_dep}`"
        );
    }

    // Confirm inactive weak optional deps (`pkcs8` everywhere, `tiff` on Windows) produce no active tree edges.
    let pkcs8_tree = std::process::Command::new("cargo")
        .args([
            "tree",
            "-e",
            "features",
            "-i",
            "pkcs8",
            "--target",
            "all",
            "--locked",
            "--offline",
        ])
        .current_dir(&root)
        .output()
        .expect("run cargo tree -i pkcs8");
    let pkcs8_out = String::from_utf8_lossy(&pkcs8_tree.stdout);
    assert!(
        pkcs8_out.trim().is_empty(),
        "Active `pkcs8` dependency edge detected in workspace:\n{pkcs8_out}"
    );
    #[cfg(windows)]
    {
        let tiff_tree = std::process::Command::new("cargo")
            .args(["tree", "-i", "tiff", "--locked", "--offline"])
            .current_dir(&root)
            .output()
            .expect("run cargo tree -i tiff");
        let tiff_out = String::from_utf8_lossy(&tiff_tree.stdout);
        assert!(
            tiff_out.trim().is_empty(),
            "Active `tiff` dependency edge detected on Windows:\n{tiff_out}"
        );
    }

    if fuzz_lock.exists() {
        let fuzz_pkgs = parse_lockfile_packages(
            "fuzz/Cargo.lock",
            &fs::read_to_string(&fuzz_lock).expect("read fuzz/Cargo.lock"),
        );
        for banned in [
            "cpal",
            "alsa-sys",
            "ron",
            "tiff",
            "signal-hook-registry",
            "egui",
            "eframe",
        ] {
            assert!(
                !fuzz_pkgs.keys().any(|(name, _)| name == banned),
                "Banned crate `{banned}` must not appear in fuzz/Cargo.lock"
            );
        }
        for (key, fuzz_info) in &fuzz_pkgs {
            if let Some(root_info) = root_pkgs.get(key) {
                assert_eq!(
                    root_info.version, fuzz_info.version,
                    "Lockfile drift for shared crate `{}` ({}): Cargo.lock={} vs fuzz/Cargo.lock={}",
                    key.0, key.1, root_info.version, fuzz_info.version
                );
                if root_info.checksum.is_some() || fuzz_info.checksum.is_some() {
                    assert_eq!(
                        root_info.checksum, fuzz_info.checksum,
                        "Lockfile SHA-256 checksum drift for shared crate `{}` ({})",
                        key.0, key.1
                    );
                }
            }
        }
    }

    assert!(is_dependency_section("dependencies.foo"));
    assert!(is_dependency_section(
        "target.'cfg(windows)'.dependencies.bar"
    ));
    assert!(is_dependency_section("workspace.dependencies.baz"));
    assert!(is_dependency_section("dev-dependencies.qux"));
    assert!(!is_dependency_section("package"));

    let bad_subtable = parse_toml_sections("[dependencies.foo]\npath = \"../foo\"\n");
    assert!(
        check_manifest_dependency_policies(std::path::Path::new("test.toml"), &bad_subtable)
            .is_err()
    );
    let good_subtable =
        parse_toml_sections("[dependencies.foo]\npath = \"../foo\"\nversion = \"0.2.0\"\n");
    assert!(
        check_manifest_dependency_policies(std::path::Path::new("test.toml"), &good_subtable)
            .is_ok()
    );
    let wild_subtable = parse_toml_sections("[dependencies.foo]\nversion = \"*\"\n");
    assert!(
        check_manifest_dependency_policies(std::path::Path::new("test.toml"), &wild_subtable)
            .is_err()
    );
}
