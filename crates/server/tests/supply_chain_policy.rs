use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug)]
enum Json {
    Null,
    Bool,
    Num,
    Str(String),
    Arr(Vec<Json>),
    Obj(BTreeMap<String, Json>),
}

impl Json {
    fn as_obj(&self) -> Option<&BTreeMap<String, Json>> {
        match self {
            Self::Obj(m) => Some(m),
            _ => None,
        }
    }

    fn as_arr(&self) -> Option<&[Json]> {
        match self {
            Self::Arr(a) => Some(a),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&mut self) -> Result<u8, String> {
        self.skip_ws();
        self.bytes
            .get(self.pos)
            .copied()
            .ok_or_else(|| "Unexpected EOF parsing JSON".to_string())
    }

    fn expect(&mut self, ch: u8) -> Result<(), String> {
        let b = self.peek()?;
        if b != ch {
            return Err(format!(
                "Expected '{}' at byte {}, found '{}'",
                ch as char, self.pos, b as char
            ));
        }
        self.pos += 1;
        Ok(())
    }

    fn parse_str(&mut self) -> Result<String, String> {
        self.expect(b'"')?;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = self
                        .bytes
                        .get(self.pos)
                        .copied()
                        .ok_or_else(|| "EOF in escape".to_string())?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\x08'),
                        b'f' => out.push('\x0c'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hex = std::str::from_utf8(
                                self.bytes
                                    .get(self.pos..self.pos + 4)
                                    .ok_or_else(|| "Truncated \\u escape".to_string())?,
                            )
                            .map_err(|e| e.to_string())?;
                            self.pos += 4;
                            let code = u16::from_str_radix(hex, 16).map_err(|e| e.to_string())?;
                            if let Some(c) = char::from_u32(u32::from(code)) {
                                out.push(c);
                            }
                        }
                        other => {
                            return Err(format!("Unsupported JSON escape '\\{}'", other as char));
                        }
                    }
                }
                _ if b < 0x80 => out.push(b as char),
                _ => {
                    let start = self.pos - 1;
                    let s = std::str::from_utf8(&self.bytes[start..]).unwrap_or_else(|e| {
                        std::str::from_utf8(&self.bytes[start..start + e.valid_up_to()]).unwrap()
                    });
                    let ch = s
                        .chars()
                        .next()
                        .ok_or_else(|| "Invalid UTF-8 in JSON".to_string())?;
                    self.pos = start + ch.len_utf8();
                    out.push(ch);
                }
            }
        }
        Err("Unterminated JSON string".into())
    }

    fn parse_val(&mut self) -> Result<Json, String> {
        match self.peek()? {
            b'"' => Ok(Json::Str(self.parse_str()?)),
            b'{' => {
                self.pos += 1;
                let mut map = BTreeMap::new();
                if self.peek()? == b'}' {
                    self.pos += 1;
                    return Ok(Json::Obj(map));
                }
                loop {
                    let key = self.parse_str()?;
                    self.expect(b':')?;
                    let val = self.parse_val()?;
                    map.insert(key, val);
                    match self.peek()? {
                        b',' => self.pos += 1,
                        b'}' => {
                            self.pos += 1;
                            break;
                        }
                        other => {
                            return Err(format!("Unexpected object separator '{}'", other as char));
                        }
                    }
                }
                Ok(Json::Obj(map))
            }
            b'[' => {
                self.pos += 1;
                let mut arr = Vec::new();
                if self.peek()? == b']' {
                    self.pos += 1;
                    return Ok(Json::Arr(arr));
                }
                loop {
                    arr.push(self.parse_val()?);
                    match self.peek()? {
                        b',' => self.pos += 1,
                        b']' => {
                            self.pos += 1;
                            break;
                        }
                        other => {
                            return Err(format!("Unexpected array separator '{}'", other as char));
                        }
                    }
                }
                Ok(Json::Arr(arr))
            }
            b't' => {
                self.expect_lit(b"true")?;
                Ok(Json::Bool)
            }
            b'f' => {
                self.expect_lit(b"false")?;
                Ok(Json::Bool)
            }
            b'n' => {
                self.expect_lit(b"null")?;
                Ok(Json::Null)
            }
            b'-' | b'0'..=b'9' => {
                while self.pos < self.bytes.len() {
                    let c = self.bytes[self.pos];
                    if c.is_ascii_digit() || matches!(c, b'-' | b'+' | b'.' | b'e' | b'E') {
                        self.pos += 1;
                    } else {
                        break;
                    }
                }
                Ok(Json::Num)
            }
            other => Err(format!("Unexpected JSON token '{}'", other as char)),
        }
    }

    fn expect_lit(&mut self, lit: &[u8]) -> Result<(), String> {
        if self.bytes.get(self.pos..self.pos + lit.len()) != Some(lit) {
            return Err("Invalid JSON literal".into());
        }
        self.pos += lit.len();
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum SpdxTok {
    LParen,
    RParen,
    And,
    Or,
    With,
    Ident(String),
}

fn tokenize_spdx(expr: &str) -> Vec<SpdxTok> {
    let mut toks = Vec::new();
    let mut cur = String::new();
    let flush = |cur: &mut String, toks: &mut Vec<SpdxTok>| {
        if cur.is_empty() {
            return;
        }
        let s = std::mem::take(cur);
        match s.as_str() {
            "AND" => toks.push(SpdxTok::And),
            "OR" => toks.push(SpdxTok::Or),
            "WITH" => toks.push(SpdxTok::With),
            _ => toks.push(SpdxTok::Ident(s)),
        }
    };
    for ch in expr.chars() {
        match ch {
            '(' => {
                flush(&mut cur, &mut toks);
                toks.push(SpdxTok::LParen);
            }
            ')' => {
                flush(&mut cur, &mut toks);
                toks.push(SpdxTok::RParen);
            }
            '/' => {
                flush(&mut cur, &mut toks);
                toks.push(SpdxTok::Or);
            }
            c if c.is_ascii_whitespace() => flush(&mut cur, &mut toks),
            c => cur.push(c),
        }
    }
    flush(&mut cur, &mut toks);
    toks
}

struct SpdxEval<'a> {
    toks: &'a [SpdxTok],
    pos: usize,
    allowed: &'a BTreeSet<String>,
}

impl<'a> SpdxEval<'a> {
    fn parse_or(&mut self) -> Result<bool, String> {
        let mut lhs = self.parse_and()?;
        while self.toks.get(self.pos) == Some(&SpdxTok::Or) {
            self.pos += 1;
            let rhs = self.parse_and()?;
            lhs = lhs || rhs;
        }
        Ok(lhs)
    }

    fn parse_and(&mut self) -> Result<bool, String> {
        let mut lhs = self.parse_atom()?;
        while self.toks.get(self.pos) == Some(&SpdxTok::And) {
            self.pos += 1;
            let rhs = self.parse_atom()?;
            lhs = lhs && rhs;
        }
        Ok(lhs)
    }

    fn parse_atom(&mut self) -> Result<bool, String> {
        match self.toks.get(self.pos) {
            Some(SpdxTok::LParen) => {
                self.pos += 1;
                let inner = self.parse_or()?;
                if self.toks.get(self.pos) != Some(&SpdxTok::RParen) {
                    return Err("Unclosed SPDX parenthesis".into());
                }
                self.pos += 1;
                Ok(inner)
            }
            Some(SpdxTok::Ident(id)) => {
                let mut full = id.trim_end_matches('+').to_string();
                self.pos += 1;
                if self.toks.get(self.pos) == Some(&SpdxTok::With) {
                    self.pos += 1;
                    if let Some(SpdxTok::Ident(exc)) = self.toks.get(self.pos) {
                        self.pos += 1;
                        full = format!("{full} WITH {exc}");
                    } else {
                        return Err("Expected exception identifier after WITH".into());
                    }
                }
                Ok(self.allowed.contains(&full))
            }
            other => Err(format!("Unexpected SPDX token: {other:?}")),
        }
    }
}

type DenyPolicy = (
    BTreeSet<String>,
    BTreeSet<String>,
    BTreeMap<String, BTreeSet<String>>,
);

fn extract_quoted_items(inner: &str) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    let mut rest = inner;
    while let Some(q1) = rest.find('"') {
        let after_q1 = &rest[q1 + 1..];
        let q2 = after_q1
            .find('"')
            .expect("unterminated string in deny.toml");
        set.insert(after_q1[..q2].to_string());
        rest = &after_q1[q2 + 1..];
    }
    set
}

fn parse_deny_toml(deny_toml: &str) -> DenyPolicy {
    assert!(
        deny_toml.contains("private = { ignore = true }"),
        "deny.toml must keep `private = {{ ignore = true }}`"
    );
    assert!(
        deny_toml.contains("wildcards = \"deny\""),
        "deny.toml must keep `wildcards = \"deny\"`"
    );
    assert!(
        deny_toml.contains("unknown-registry = \"deny\""),
        "deny.toml must keep `unknown-registry = \"deny\"`"
    );
    assert!(
        deny_toml.contains("unknown-git = \"deny\""),
        "deny.toml must keep `unknown-git = \"deny\"`"
    );

    let extract_string_array = |section: &str, key: &str| -> BTreeSet<String> {
        let sec_pos = deny_toml.find(section).expect("missing deny.toml section");
        let after_sec = &deny_toml[sec_pos..];
        let key_pos = after_sec.find(key).expect("missing deny.toml array key");
        let after_eq = &after_sec[key_pos + key.len()..];
        let open = after_eq.find('[').expect("missing '['");
        let close = after_eq[open..].find(']').expect("missing ']'") + open;
        extract_quoted_items(&after_eq[open + 1..close])
    };

    let licenses = extract_string_array("[licenses]", "allow");
    let registries = extract_string_array("[sources]", "allow-registry");

    let mut exceptions: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut rest = deny_toml;
    while let Some(pos) = rest.find("[[licenses.exceptions]]") {
        let block_start = pos + "[[licenses.exceptions]]".len();
        let after = &rest[block_start..];
        let block_end = after
            .find("\n[")
            .or_else(|| after.find("\r\n["))
            .unwrap_or(after.len());
        let block = &after[..block_end];
        if let Some(a_pos) = block.find("allow")
            && let Some(open) = block[a_pos..].find('[')
            && let Some(close) = block[a_pos + open..].find(']')
            && let Some(c_pos) = block.find("crate")
            && let Some(q1) = block[c_pos..].find('"')
            && let Some(q2) = block[c_pos + q1 + 1..].find('"')
        {
            let crate_name = &block[c_pos + q1 + 1..c_pos + q1 + 1 + q2];
            let extra = extract_quoted_items(&block[a_pos + open + 1..a_pos + open + close]);
            exceptions
                .entry(crate_name.to_string())
                .or_default()
                .extend(extra);
        }
        rest = &after[block_end.min(after.len())..];
    }

    (licenses, registries, exceptions)
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn assert_no_wildcard_versions(toml_path: &Path) {
    let raw = fs::read_to_string(toml_path).expect("read Cargo.toml");
    let mut in_deps = false;
    for (idx, line) in raw.lines().enumerate() {
        let no_comment = line.split('#').next().unwrap_or("").trim();
        if no_comment.starts_with('[') && no_comment.ends_with(']') {
            in_deps = no_comment.contains("dependencies");
            continue;
        }
        if !in_deps || no_comment.is_empty() {
            continue;
        }
        assert!(
            !no_comment.contains("\"*\""),
            "Wildcard dependency version `*` forbidden by deny.toml in {}:{}",
            toml_path.display(),
            idx + 1
        );
    }
}

fn host_target_triple() -> String {
    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_string());
    let out = Command::new(&rustc)
        .arg("-vV")
        .output()
        .expect("run rustc -vV");
    assert!(out.status.success(), "rustc -vV failed");
    let text = String::from_utf8_lossy(&out.stdout);
    text.lines()
        .find_map(|l| l.strip_prefix("host: "))
        .map(str::trim)
        .expect("missing host triple in rustc -vV")
        .to_string()
}

fn verify_lockfile_sources_all_platforms(lock_path: &Path, allowed_registries: &BTreeSet<String>) {
    let raw = fs::read_to_string(lock_path).expect("read Cargo.lock");
    let mut cur_name = String::new();
    let mut lock_external = 0usize;
    for line in raw.lines().map(str::trim) {
        if line == "[[package]]" {
            cur_name.clear();
            continue;
        }
        if let Some(rest) = line.strip_prefix("name = \"")
            && let Some(end) = rest.find('"')
        {
            cur_name = rest[..end].to_string();
        } else if let Some(rest) = line.strip_prefix("source = \"")
            && let Some(end) = rest.find('"')
        {
            lock_external += 1;
            let src = &rest[..end];
            let reg_uri = src.strip_prefix("registry+").unwrap_or_else(|| {
                panic!("Disallowed non-registry source in Cargo.lock for {cur_name}: {src}")
            });
            assert!(
                allowed_registries.contains(reg_uri),
                "Disallowed registry `{reg_uri}` in Cargo.lock for {cur_name}"
            );
        }
    }
    assert!(
        lock_external >= 100,
        "Expected full Cargo.lock external package set, found {lock_external}"
    );
}

#[test]
fn supply_chain_matches_deny_toml_without_external_binary() {
    let root = workspace_root();
    let deny_raw = fs::read_to_string(root.join("deny.toml")).expect("read deny.toml");
    let (allowed_licenses, allowed_registries, license_exceptions) = parse_deny_toml(&deny_raw);

    assert!(
        !root.join("LICENSE").exists(),
        "Repo policy forbids LICENSE file"
    );

    let manifests = [
        root.join("Cargo.toml"),
        root.join("crates/proto/Cargo.toml"),
        root.join("crates/crypto/Cargo.toml"),
        root.join("crates/server/Cargo.toml"),
        root.join("crates/client-core/Cargo.toml"),
        root.join("crates/client/Cargo.toml"),
        root.join("fuzz/Cargo.toml"),
    ];
    for m in &manifests {
        assert_no_wildcard_versions(m);
    }
    verify_lockfile_sources_all_platforms(&root.join("Cargo.lock"), &allowed_registries);

    let host = host_target_triple();
    let cargo_bin = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string());
    let mut targets = vec![host.clone()];
    for extra in ["x86_64-pc-windows-gnu", "x86_64-pc-windows-msvc"] {
        if extra != host {
            targets.push(extra.to_string());
        }
    }

    let mut checked_external = 0usize;
    let mut violations = Vec::new();
    for target in &targets {
        let output = Command::new(&cargo_bin)
            .args([
                "metadata",
                "--format-version",
                "1",
                "--locked",
                "--offline",
                "--all-features",
                "--filter-platform",
                target,
                "--manifest-path",
            ])
            .arg(root.join("Cargo.toml"))
            .output()
            .expect("run cargo metadata --locked --offline");

        if !output.status.success() {
            let err = String::from_utf8_lossy(&output.stderr);
            if *target != host && err.contains("--offline was specified") {
                continue;
            }
            panic!("cargo metadata failed for {target}: {err}");
        }

        let json_text = String::from_utf8(output.stdout).expect("UTF-8 cargo metadata");
        let mut parser = JsonParser::new(&json_text);
        let root_val = parser.parse_val().expect("parse cargo metadata JSON");
        let packages = root_val
            .as_obj()
            .and_then(|o| o.get("packages"))
            .and_then(Json::as_arr)
            .expect("packages array in cargo metadata");

        for pkg_val in packages {
            let pkg = pkg_val.as_obj().expect("package object");
            let name = pkg.get("name").and_then(Json::as_str).unwrap_or("?");
            let version = pkg.get("version").and_then(Json::as_str).unwrap_or("?");
            let source = pkg.get("source");

            match source {
                None | Some(Json::Null) => {
                    if !name.starts_with("cescord-") {
                        violations.push(format!("[{target}] Unexpected local package: {name}"));
                    }
                }
                Some(Json::Str(src)) => {
                    checked_external += 1;
                    match src.strip_prefix("registry+") {
                        Some(reg_uri) if allowed_registries.contains(reg_uri) => {}
                        Some(reg_uri) => violations.push(format!(
                            "[{target}] Disallowed registry `{reg_uri}` for {name} {version}"
                        )),
                        None => violations.push(format!(
                            "[{target}] Disallowed non-registry source for {name} {version}: {src}"
                        )),
                    }

                    match pkg.get("license").and_then(Json::as_str) {
                        None => {
                            let lf = pkg
                                .get("license_file")
                                .and_then(Json::as_str)
                                .unwrap_or("<none>");
                            violations.push(format!(
                                "[{target}] External crate {name} {version} missing SPDX `license` (license_file={lf})"
                            ));
                        }
                        Some(license_expr) => {
                            let toks = tokenize_spdx(license_expr);
                            let merged_allowed;
                            let effective_allowed = if let Some(extra) =
                                license_exceptions.get(name)
                            {
                                merged_allowed = allowed_licenses.union(extra).cloned().collect();
                                &merged_allowed
                            } else {
                                &allowed_licenses
                            };
                            let mut eval = SpdxEval {
                                toks: &toks,
                                pos: 0,
                                allowed: effective_allowed,
                            };
                            match eval.parse_or() {
                                Ok(true) if eval.pos == toks.len() => {}
                                Ok(_) => violations.push(format!(
                                    "[{target}] Disallowed license `{license_expr}` on {name} {version}"
                                )),
                                Err(e) => violations.push(format!(
                                    "[{target}] Failed to parse SPDX `{license_expr}` for {name} {version}: {e}"
                                )),
                            }
                        }
                    }
                }
                Some(other) => violations.push(format!(
                    "[{target}] Unexpected source field on {name}: {other:?}"
                )),
            }
        }
    }

    assert!(
        violations.is_empty(),
        "Supply-chain policy violations ({}):\n{}",
        violations.len(),
        violations.join("\n")
    );

    assert!(
        checked_external >= 50,
        "Expected substantial Cargo dependency graph, saw only {checked_external} external crates"
    );
}
