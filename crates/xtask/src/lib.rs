#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

const VALID_BINDINGS: &[&str] = &["direct", "extracted", "model-bound"];
const SCHEMA_V2: &str = "philia093-proof-ratchet/v2";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofStats {
    pub proofs_on_disk: usize,
    pub manifest_entries: usize,
    pub manifests_loaded: usize,
    pub unbound_proofs: usize,
    pub orphan_crates: usize,
    pub symbols_checked: usize,
    pub constants_checked: usize,
}

#[derive(Debug, Clone, PartialEq)]
pub struct RatchetReport {
    pub verus_proof_fns: usize,
    pub kani_harnesses: usize,
    pub loom_tests: usize,
    pub lean_theorems: usize,
    pub host_tests: usize,
    pub verus_escapes: usize,
    pub kani_assumes: usize,
    pub lean_escapes: usize,
    pub loom_ungated_files: usize,
    pub pure_safe_pct: f64,
    pub tcb_pct: f64,
    pub uefi_unsafe_tokens: usize,
}

#[derive(Debug, Default)]
struct ParsedManifest {
    max_unbound: Option<i64>,
    max_orphans: Option<i64>,
    entries: Vec<ManifestEntry>,
}

#[derive(Debug, Default)]
struct ManifestEntry {
    proof: Option<String>,
    binding: Option<String>,
    targets: Vec<String>,
    symbols: Vec<String>,
    constants: BTreeMap<String, i128>,
    constant_errors: Vec<String>,
}

pub fn find_repo_root(start: &Path) -> Option<PathBuf> {
    let mut cur = start.to_path_buf();
    loop {
        if cur.join("formal").is_dir()
            && cur.join("crates").is_dir()
            && cur.join("Cargo.toml").is_file()
        {
            return Some(cur);
        }
        if !cur.pop() {
            return None;
        }
    }
}

pub fn normalize_rel(repo_root: &Path, path: &Path) -> String {
    let rel = path.strip_prefix(repo_root).unwrap_or(path);
    rel.to_string_lossy().replace('\\', "/")
}

fn clean_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn resolve_rel(repo_root: &Path, base_dir: &Path, raw: &str) -> String {
    let joined = clean_path(&base_dir.join(raw));
    normalize_rel(repo_root, &joined)
}

fn is_xtask_crate(crates_dir: &Path, path: &Path) -> bool {
    path.strip_prefix(crates_dir)
        .ok()
        .and_then(|rel| rel.components().next())
        .is_some_and(|c| c.as_os_str() == "xtask")
}

pub fn strip_rust_comments(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0usize;
    let mut block_depth = 0usize;
    let mut in_str = false;
    while i < bytes.len() {
        let ch = bytes[i];
        let nxt = bytes.get(i + 1).copied().unwrap_or(0);
        if block_depth > 0 {
            if ch == b'/' && nxt == b'*' {
                block_depth += 1;
                i += 2;
            } else if ch == b'*' && nxt == b'/' {
                block_depth -= 1;
                i += 2;
            } else if ch == b'\n' {
                out.push('\n');
                i += 1;
            } else {
                i += 1;
            }
            continue;
        }
        if in_str {
            let s = &text[i..];
            let Some(c) = s.chars().next() else {
                break;
            };
            out.push(c);
            i += c.len_utf8();
            if c == '\\' && i < bytes.len() {
                if let Some(esc) = text[i..].chars().next() {
                    out.push(esc);
                    i += esc.len_utf8();
                }
            } else if c == '"' {
                in_str = false;
            }
            continue;
        }
        if ch == b'/' && nxt == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if ch == b'/' && nxt == b'*' {
            block_depth = 1;
            i += 2;
            continue;
        }
        if ch == b'"' {
            in_str = true;
            out.push('"');
            i += 1;
            continue;
        }
        let Some(c) = text[i..].chars().next() else {
            break;
        };
        out.push(c);
        i += c.len_utf8();
    }
    out
}

pub fn strip_rust_comments_and_strings(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0usize;
    let mut block_depth = 0usize;
    while i < bytes.len() {
        let ch = bytes[i];
        let nxt = bytes.get(i + 1).copied().unwrap_or(0);
        if block_depth > 0 {
            if ch == b'/' && nxt == b'*' {
                block_depth += 1;
                i += 2;
            } else if ch == b'*' && nxt == b'/' {
                block_depth -= 1;
                i += 2;
            } else if ch == b'\n' {
                out.push('\n');
                i += 1;
            } else {
                i += 1;
            }
            continue;
        }
        if ch == b'/' && nxt == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if ch == b'/' && nxt == b'*' {
            block_depth = 1;
            i += 2;
            continue;
        }
        if matches!(ch, b'r' | b'b' | b'c')
            && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'))
        {
            let mut j = i;
            if matches!(ch, b'b' | b'c') && bytes.get(j + 1).copied() == Some(b'r') {
                j += 1;
            }
            if bytes[j] == b'r' {
                let mut k = j + 1;
                while bytes.get(k).copied() == Some(b'#') {
                    k += 1;
                }
                if bytes.get(k).copied() == Some(b'"') {
                    let hashes = k - (j + 1);
                    let mut end_delim = String::with_capacity(1 + hashes);
                    end_delim.push('"');
                    for _ in 0..hashes {
                        end_delim.push('#');
                    }
                    i = k + 1;
                    if let Some(pos) = text[i..].find(&end_delim) {
                        for c in text[i..i + pos].chars() {
                            if c == '\n' {
                                out.push('\n');
                            }
                        }
                        out.push(' ');
                        i += pos + end_delim.len();
                    } else {
                        for c in text[i..].chars() {
                            if c == '\n' {
                                out.push('\n');
                            }
                        }
                        break;
                    }
                    continue;
                }
            }
        }
        if ch == b'\'' {
            if i + 2 < bytes.len() && bytes[i + 1] != b'\\' && bytes[i + 2] == b'\'' {
                out.push(' ');
                i += 3;
                continue;
            }
            if bytes.get(i + 1).copied() == Some(b'\\')
                && let Some(rel_end) = text[i + 2..].find('\'')
            {
                let slice = &text[i + 2..i + 2 + rel_end];
                if rel_end <= 8 && !slice.contains('\n') {
                    out.push(' ');
                    i += 2 + rel_end + 1;
                    continue;
                }
            }
        }
        if ch == b'"' {
            i += 1;
            while i < bytes.len() {
                let sc = bytes[i];
                if sc == b'\\' && i + 1 < bytes.len() {
                    if bytes[i + 1] == b'\n' {
                        out.push('\n');
                    }
                    i += 2;
                    continue;
                }
                if sc == b'\n' {
                    out.push('\n');
                }
                if sc == b'"' {
                    i += 1;
                    break;
                }
                if let Some(c) = text[i..].chars().next() {
                    i += c.len_utf8();
                } else {
                    break;
                }
            }
            out.push(' ');
            continue;
        }
        let Some(c) = text[i..].chars().next() else {
            break;
        };
        out.push(c);
        i += c.len_utf8();
    }
    out
}

pub fn strip_lean_comments(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0usize;
    let mut block_depth = 0usize;
    while i < bytes.len() {
        let ch = bytes[i];
        let nxt = bytes.get(i + 1).copied().unwrap_or(0);
        if block_depth > 0 {
            if ch == b'/' && nxt == b'-' {
                block_depth += 1;
                i += 2;
            } else if ch == b'-' && nxt == b'/' {
                block_depth -= 1;
                i += 2;
            } else if ch == b'\n' {
                out.push('\n');
                i += 1;
            } else {
                i += 1;
            }
            continue;
        }
        if ch == b'-' && nxt == b'-' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if ch == b'/' && nxt == b'-' {
            block_depth = 1;
            i += 2;
            continue;
        }
        let Some(c) = text[i..].chars().next() else {
            break;
        };
        out.push(c);
        i += c.len_utf8();
    }
    out
}

fn is_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn count_word_matches(text: &str, words: &[&str]) -> usize {
    let bytes = text.as_bytes();
    let mut count = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if is_ident_char(bytes[i]) {
            let start = i;
            while i < bytes.len() && is_ident_char(bytes[i]) {
                i += 1;
            }
            let tok = &text[start..i];
            if words.contains(&tok) {
                count += 1;
            }
        } else {
            i += 1;
        }
    }
    count
}

fn count_substring_boundary(text: &str, needle: &str) -> usize {
    let nbytes = needle.as_bytes();
    let bytes = text.as_bytes();
    let mut count = 0usize;
    let mut pos = 0usize;
    while let Some(rel) = text[pos..].find(needle) {
        let start = pos + rel;
        let end = start + nbytes.len();
        let left_ok = start == 0 || !is_ident_char(bytes[start - 1]);
        let right_ok = end == bytes.len() || !is_ident_char(bytes[end]);
        if left_ok && right_ok {
            count += 1;
        }
        pos = end;
    }
    count
}

fn count_kani_proof_attrs(cleaned: &str) -> usize {
    let mut count = 0usize;
    let mut pos = 0usize;
    while let Some(rel) = cleaned[pos..].find("#[") {
        let start = pos + rel + 2;
        if let Some(end_rel) = cleaned[start..].find(']') {
            let inner: String = cleaned[start..start + end_rel]
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect();
            if inner == "kani::proof" {
                count += 1;
            }
            pos = start + end_rel + 1;
        } else {
            break;
        }
    }
    count
}

fn count_verus_proof_fns(cleaned: &str) -> usize {
    cleaned
        .lines()
        .filter(|line| {
            let mut rest = line.trim_start();
            if let Some(after_pub) = rest.strip_prefix("pub")
                && after_pub
                    .as_bytes()
                    .first()
                    .is_some_and(|b| b.is_ascii_whitespace())
            {
                rest = after_pub.trim_start();
            }
            let Some(after_proof) = rest.strip_prefix("proof") else {
                return false;
            };
            if !after_proof
                .as_bytes()
                .first()
                .is_some_and(|b| b.is_ascii_whitespace())
            {
                return false;
            }
            let after_ws = after_proof.trim_start();
            after_ws.strip_prefix("fn").is_some_and(|r| {
                r.as_bytes()
                    .first()
                    .is_some_and(|b| b.is_ascii_whitespace())
            })
        })
        .count()
}

fn count_lean_theorems(cleaned: &str) -> usize {
    cleaned
        .lines()
        .filter(|line| {
            line.strip_prefix("theorem").is_some_and(|r| {
                r.as_bytes()
                    .first()
                    .is_some_and(|b| b.is_ascii_whitespace())
            })
        })
        .count()
}

fn has_loom_cfg_gate(cleaned: &str) -> bool {
    let compact: String = cleaned.chars().filter(|c| !c.is_whitespace()).collect();
    compact.contains("cfg(all(test,loom))")
}

fn strip_rust_int_suffix(raw: &str) -> &str {
    for suf in [
        "u128", "i128", "usize", "isize", "u64", "i64", "u32", "i32", "u16", "i16", "u8", "i8",
    ] {
        if let Some(head) = raw.strip_suffix(suf) {
            return head.trim_end();
        }
    }
    raw
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum IntTok {
    Num(i128),
    Shl,
    Shr,
    Plus,
    Minus,
    Mul,
    LParen,
    RParen,
}

fn tokenize_int_expr(expr: &str) -> Option<Vec<IntTok>> {
    let mut raw = expr.split("--").next().unwrap_or(expr).trim();
    if let Some((before_as, _)) = raw.split_once(" as ") {
        raw = before_as.trim();
    }
    raw = strip_rust_int_suffix(raw);
    let bytes = raw.as_bytes();
    let mut tokens = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let ch = bytes[i];
        let nxt = bytes.get(i + 1).copied().unwrap_or(0);
        match (ch, nxt) {
            (b'<', b'<') => {
                tokens.push(IntTok::Shl);
                i += 2;
            }
            (b'>', b'>') => {
                tokens.push(IntTok::Shr);
                i += 2;
            }
            (b'+', _) => {
                tokens.push(IntTok::Plus);
                i += 1;
            }
            (b'-', _) => {
                tokens.push(IntTok::Minus);
                i += 1;
            }
            (b'*', _) => {
                tokens.push(IntTok::Mul);
                i += 1;
            }
            (b'(', _) => {
                tokens.push(IntTok::LParen);
                i += 1;
            }
            (b')', _) => {
                tokens.push(IntTok::RParen);
                i += 1;
            }
            (b'0'..=b'9', _) => {
                let start = i;
                while i < bytes.len()
                    && (bytes[i].is_ascii_hexdigit()
                        || matches!(bytes[i], b'_' | b'x' | b'X' | b'b' | b'B' | b'o' | b'O'))
                {
                    i += 1;
                }
                let lit = &raw[start..i].replace('_', "");
                let val = if let Some(h) = lit.strip_prefix("0x").or_else(|| lit.strip_prefix("0X"))
                {
                    i128::from_str_radix(h, 16).ok()?
                } else if let Some(b) = lit.strip_prefix("0b").or_else(|| lit.strip_prefix("0B")) {
                    i128::from_str_radix(b, 2).ok()?
                } else if let Some(o) = lit.strip_prefix("0o").or_else(|| lit.strip_prefix("0O")) {
                    i128::from_str_radix(o, 8).ok()?
                } else {
                    lit.parse::<i128>().ok()?
                };
                tokens.push(IntTok::Num(val));
                let tail = &raw[i..];
                for suf in [
                    "u128", "i128", "usize", "isize", "u64", "i64", "u32", "i32", "u16", "i16",
                    "u8", "i8",
                ] {
                    if let Some(after) = tail.strip_prefix(suf)
                        && (after.is_empty() || !is_ident_char(after.as_bytes()[0]))
                    {
                        i += suf.len();
                        break;
                    }
                }
            }
            _ => return None,
        }
    }
    if tokens.is_empty() {
        None
    } else {
        Some(tokens)
    }
}

struct IntParser<'a> {
    tokens: &'a [IntTok],
    idx: usize,
}

impl IntParser<'_> {
    fn parse_shift(&mut self) -> Option<i128> {
        let mut val = self.parse_add()?;
        while let Some(tok) = self.tokens.get(self.idx) {
            match tok {
                IntTok::Shl => {
                    self.idx += 1;
                    let rhs = self.parse_add()?;
                    if !(0..=127).contains(&rhs) {
                        return None;
                    }
                    val = val.checked_shl(u32::try_from(rhs).ok()?)?;
                }
                IntTok::Shr => {
                    self.idx += 1;
                    let rhs = self.parse_add()?;
                    if !(0..=127).contains(&rhs) {
                        return None;
                    }
                    val = val.checked_shr(u32::try_from(rhs).ok()?)?;
                }
                _ => break,
            }
        }
        Some(val)
    }

    fn parse_add(&mut self) -> Option<i128> {
        let mut val = self.parse_mul()?;
        while let Some(tok) = self.tokens.get(self.idx) {
            match tok {
                IntTok::Plus => {
                    self.idx += 1;
                    val = val.checked_add(self.parse_mul()?)?;
                }
                IntTok::Minus => {
                    self.idx += 1;
                    val = val.checked_sub(self.parse_mul()?)?;
                }
                _ => break,
            }
        }
        Some(val)
    }

    fn parse_mul(&mut self) -> Option<i128> {
        let mut val = self.parse_atom()?;
        while self.tokens.get(self.idx) == Some(&IntTok::Mul) {
            self.idx += 1;
            val = val.checked_mul(self.parse_atom()?)?;
        }
        Some(val)
    }

    fn parse_atom(&mut self) -> Option<i128> {
        match self.tokens.get(self.idx)? {
            IntTok::LParen => {
                self.idx += 1;
                let val = self.parse_shift()?;
                if self.tokens.get(self.idx) != Some(&IntTok::RParen) {
                    return None;
                }
                self.idx += 1;
                Some(val)
            }
            IntTok::Minus => {
                self.idx += 1;
                self.parse_atom()?.checked_neg()
            }
            IntTok::Num(n) => {
                self.idx += 1;
                Some(*n)
            }
            _ => None,
        }
    }
}

pub fn parse_simple_int(expr: &str) -> Option<i128> {
    let tokens = tokenize_int_expr(expr)?;
    let mut parser = IntParser {
        tokens: &tokens,
        idx: 0,
    };
    let val = parser.parse_shift()?;
    if parser.idx == tokens.len() {
        Some(val)
    } else {
        None
    }
}

fn extract_rust_consts(cleaned: &str) -> BTreeMap<String, Vec<i128>> {
    let mut out: BTreeMap<String, Vec<i128>> = BTreeMap::new();
    let bytes = cleaned.as_bytes();
    let mut pos = 0usize;
    while let Some(rel) = cleaned[pos..].find("const") {
        let start = pos + rel;
        let end = start + 5;
        pos = end;
        let left_ok = start == 0 || !is_ident_char(bytes[start - 1]);
        let right_ok = end < bytes.len() && bytes[end].is_ascii_whitespace();
        if !left_ok || !right_ok {
            continue;
        }
        let after_const = cleaned[end..].trim_start();
        let name_len = after_const
            .bytes()
            .take_while(|&b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
            .count();
        if name_len == 0 {
            continue;
        }
        let name = &after_const[..name_len];
        let Some(after_colon) = after_const[name_len..].trim_start().strip_prefix(':') else {
            continue;
        };
        let after_colon = after_colon.trim_start();
        let ty_len = after_colon
            .bytes()
            .take_while(|&b| is_ident_char(b))
            .count();
        if ty_len == 0 {
            continue;
        }
        let Some(after_eq) = after_colon[ty_len..].trim_start().strip_prefix('=') else {
            continue;
        };
        let Some((expr, _)) = after_eq.split_once(';') else {
            continue;
        };
        if let Some(val) = parse_simple_int(expr) {
            out.entry(name.to_string()).or_default().push(val);
        }
    }
    out
}

fn extract_lean_consts(cleaned: &str) -> BTreeMap<String, Vec<i128>> {
    let mut out: BTreeMap<String, Vec<i128>> = BTreeMap::new();
    for line in cleaned.lines() {
        let mut rest = line.trim();
        for kw in ["private", "protected", "noncomputable"] {
            if let Some(after) = rest.strip_prefix(kw)
                && after
                    .as_bytes()
                    .first()
                    .is_some_and(|b| b.is_ascii_whitespace())
            {
                rest = after.trim_start();
            }
        }
        let Some(after_def) = rest.strip_prefix("def") else {
            continue;
        };
        if !after_def
            .as_bytes()
            .first()
            .is_some_and(|b| b.is_ascii_whitespace())
        {
            continue;
        }
        let after_def = after_def.trim_start();
        let Some((lhs, rhs)) = after_def.split_once(":=") else {
            continue;
        };
        let name = lhs.split([':', ' ', '\t']).next().unwrap_or("");
        if !name.is_empty()
            && name.bytes().all(is_ident_char)
            && let Some(val) = parse_simple_int(rhs)
        {
            out.entry(name.to_string()).or_default().push(val);
        }
    }
    out
}

pub fn has_rust_symbol(cleaned: &str, symbol: &str) -> bool {
    let bytes = cleaned.as_bytes();
    let sbytes = symbol.as_bytes();
    let mut pos = 0usize;
    while let Some(rel) = cleaned[pos..].find(symbol) {
        let start = pos + rel;
        let end = start + sbytes.len();
        let right_ok = end == bytes.len() || !is_ident_char(bytes[end]);
        let left_ok = start == 0 || !is_ident_char(bytes[start - 1]);
        if left_ok && right_ok {
            let prefix = cleaned[..start].trim_end();
            let prev_tok = prefix
                .rsplit(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '!')
                .next()
                .unwrap_or("");
            if matches!(
                prev_tok,
                "fn" | "struct"
                    | "enum"
                    | "trait"
                    | "type"
                    | "const"
                    | "static"
                    | "mod"
                    | "macro_rules!"
            ) {
                return true;
            }
        }
        pos = start + 1;
    }
    false
}

fn collect_files_recursive(dir: &Path, ext: &str, out: &mut BTreeSet<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if path
                .file_name()
                .is_some_and(|n| n == "target" || n == ".git")
            {
                continue;
            }
            collect_files_recursive(&path, ext, out);
        } else if path.is_file() && path.extension().and_then(|e| e.to_str()) == Some(ext) {
            out.insert(path);
        }
    }
}

pub fn discover_proof_files(repo_root: &Path) -> Vec<PathBuf> {
    let mut found = BTreeSet::new();

    let legacy_verus = repo_root.join("formal").join("verus");
    if legacy_verus.is_dir()
        && let Ok(entries) = fs::read_dir(&legacy_verus)
    {
        for e in entries.flatten() {
            let p = e.path();
            if p.is_file() && p.extension().and_then(|x| x.to_str()) == Some("rs") {
                found.insert(p);
            }
        }
    }

    let legacy_lean = repo_root.join("formal").join("lean");
    if legacy_lean.is_dir() {
        collect_files_recursive(&legacy_lean, "lean", &mut found);
    }

    let crates_dir = repo_root.join("crates");
    if crates_dir.is_dir()
        && let Ok(crates) = fs::read_dir(&crates_dir)
    {
        for c in crates.flatten() {
            let cpath = c.path();
            if !cpath.is_dir() || is_xtask_crate(&crates_dir, &cpath) {
                continue;
            }
            let old_verus = cpath.join("verus");
            if old_verus.is_dir()
                && let Ok(entries) = fs::read_dir(&old_verus)
            {
                for e in entries.flatten() {
                    let p = e.path();
                    if p.is_file() && p.extension().and_then(|x| x.to_str()) == Some("rs") {
                        found.insert(p);
                    }
                }
            }
            let proofs_verus = cpath.join("proofs").join("verus");
            if proofs_verus.is_dir()
                && let Ok(entries) = fs::read_dir(&proofs_verus)
            {
                for e in entries.flatten() {
                    let p = e.path();
                    if p.is_file() && p.extension().and_then(|x| x.to_str()) == Some("rs") {
                        found.insert(p);
                    }
                }
            }
            let proofs_lean = cpath.join("proofs").join("lean");
            if proofs_lean.is_dir() {
                collect_files_recursive(&proofs_lean, "lean", &mut found);
            }
        }
    }

    found.into_iter().collect()
}

fn parse_toml_string(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if let Some(inner) = trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                match chars.next() {
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some('n') => out.push('\n'),
                    Some('t') => out.push('\t'),
                    Some(other) => out.push(other),
                    None => return Err(format!("trailing backslash in string: {trimmed}")),
                }
            } else {
                out.push(c);
            }
        }
        return Ok(out);
    }
    if let Some(inner) = trimmed
        .strip_prefix('\'')
        .and_then(|s| s.strip_suffix('\''))
    {
        return Ok(inner.to_string());
    }
    Err(format!("expected TOML string, got: {trimmed}"))
}

fn parse_toml_string_array(raw: &str) -> Result<Vec<String>, String> {
    let trimmed = raw.trim();
    let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) else {
        return Err(format!("expected TOML array, got: {trimmed}"));
    };
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for c in inner.chars() {
        if let Some(q) = quote {
            cur.push(c);
            if escaped {
                escaped = false;
            } else if c == '\\' && q == '"' {
                escaped = true;
            } else if c == q {
                quote = None;
            }
        } else {
            match c {
                '"' | '\'' => {
                    quote = Some(c);
                    cur.push(c);
                }
                ',' => {
                    let item = cur.trim();
                    if !item.is_empty() {
                        out.push(parse_toml_string(item)?);
                    }
                    cur.clear();
                }
                _ => cur.push(c),
            }
        }
    }
    if quote.is_some() {
        return Err(format!("unterminated string in array: {trimmed}"));
    }
    let tail = cur.trim();
    if !tail.is_empty() {
        out.push(parse_toml_string(tail)?);
    }
    Ok(out)
}

fn parse_toml_inline_int_table(raw: &str) -> (BTreeMap<String, i128>, Vec<String>) {
    let mut map = BTreeMap::new();
    let mut errs = Vec::new();
    let trimmed = raw.trim();
    let Some(inner) = trimmed.strip_prefix('{').and_then(|s| s.strip_suffix('}')) else {
        errs.push(format!(
            "expected inline table for constants, got: {trimmed}"
        ));
        return (map, errs);
    };
    for part in inner.split(',') {
        let item = part.trim();
        if item.is_empty() {
            continue;
        }
        let Some((k, v)) = item.split_once('=') else {
            errs.push(format!("invalid constant entry: {item}"));
            continue;
        };
        let key = k.trim().to_string();
        let val_str = v.trim().replace('_', "");
        match val_str.parse::<i128>() {
            Ok(num) => {
                map.insert(key, num);
            }
            Err(_) => errs.push(format!(
                "constant '{key}' must be an integer, got: {val_str}"
            )),
        }
    }
    (map, errs)
}

fn strip_toml_comment(line: &str) -> &str {
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for (idx, c) in line.char_indices() {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if c == '\\' && q == '"' {
                escaped = true;
            } else if c == q {
                quote = None;
            }
        } else {
            match c {
                '"' | '\'' => quote = Some(c),
                '#' => return &line[..idx],
                _ => {}
            }
        }
    }
    line
}

fn parse_manifest_toml(
    text: &str,
    allow_ratchet: bool,
    source: &str,
) -> Result<ParsedManifest, Vec<String>> {
    let mut parsed = ParsedManifest::default();
    let mut errors = Vec::new();
    let mut section = String::new();
    let mut current_entry: Option<ManifestEntry> = None;

    let lines: Vec<&str> = text.lines().collect();
    let mut i = 0usize;
    while i < lines.len() {
        let line = strip_toml_comment(lines[i]).trim();
        i += 1;
        if line.is_empty() {
            continue;
        }
        if line == "[[entry]]" {
            if let Some(e) = current_entry.take() {
                parsed.entries.push(e);
            }
            section = "entry".to_string();
            current_entry = Some(ManifestEntry::default());
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            if let Some(e) = current_entry.take() {
                parsed.entries.push(e);
            }
            section = line[1..line.len() - 1].trim().to_string();
            if section == "ratchet" && !allow_ratchet {
                errors.push(format!("{source}: must not define [ratchet]"));
            }
            continue;
        }
        let Some((k, v_start)) = line.split_once('=') else {
            errors.push(format!("{source}: invalid line: {line}"));
            continue;
        };
        let key = k.trim();
        let mut val = v_start.trim().to_string();
        if val.starts_with('[') && !val.ends_with(']') {
            while i < lines.len() {
                let next_line = strip_toml_comment(lines[i]).trim();
                i += 1;
                if next_line.is_empty() {
                    continue;
                }
                val.push(' ');
                val.push_str(next_line);
                if next_line.ends_with(']') {
                    break;
                }
            }
        }
        if section == "ratchet" {
            match key {
                "max_unbound_proofs" => match val.replace('_', "").parse::<i64>() {
                    Ok(n) if n >= 0 => parsed.max_unbound = Some(n),
                    _ => errors.push(format!("{source}: invalid max_unbound_proofs: {val}")),
                },
                "max_orphan_crates" => match val.replace('_', "").parse::<i64>() {
                    Ok(n) if n >= 0 => parsed.max_orphans = Some(n),
                    _ => errors.push(format!("{source}: invalid max_orphan_crates: {val}")),
                },
                _ => {}
            }
        } else if section == "entry" {
            let Some(entry) = current_entry.as_mut() else {
                continue;
            };
            match key {
                "proof" => match parse_toml_string(&val) {
                    Ok(s) => entry.proof = Some(s),
                    Err(e) => errors.push(format!("{source}: {e}")),
                },
                "binding" => match parse_toml_string(&val) {
                    Ok(s) => entry.binding = Some(s),
                    Err(e) => errors.push(format!("{source}: {e}")),
                },
                "targets" => match parse_toml_string_array(&val) {
                    Ok(arr) => entry.targets = arr,
                    Err(e) => errors.push(format!("{source}: {e}")),
                },
                "symbols" => match parse_toml_string_array(&val) {
                    Ok(arr) => entry.symbols = arr,
                    Err(e) => errors.push(format!("{source}: {e}")),
                },
                "constants" => {
                    let (map, mut cerrs) = parse_toml_inline_int_table(&val);
                    entry.constants = map;
                    entry.constant_errors.append(&mut cerrs);
                }
                _ => {}
            }
        }
    }
    if let Some(e) = current_entry.take() {
        parsed.entries.push(e);
    }
    if errors.is_empty() {
        Ok(parsed)
    } else {
        Err(errors)
    }
}

fn discover_crate_manifests(repo_root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let crates_dir = repo_root.join("crates");
    if !crates_dir.is_dir() {
        return out;
    }
    let Ok(entries) = fs::read_dir(&crates_dir) else {
        return out;
    };
    for e in entries.flatten() {
        let cpath = e.path();
        if !cpath.is_dir() || is_xtask_crate(&crates_dir, &cpath) {
            continue;
        }
        let m = cpath.join("proofs").join("manifest.toml");
        if m.is_file() {
            out.push(m);
        }
    }
    out.sort();
    out
}

pub fn discover_orphan_crates(repo_root: &Path) -> Vec<String> {
    let cargo_path = repo_root.join("Cargo.toml");
    let crates_dir = repo_root.join("crates");
    if !cargo_path.is_file() || !crates_dir.is_dir() {
        return Vec::new();
    }
    let Ok(cargo_text) = fs::read_to_string(&cargo_path) else {
        return Vec::new();
    };
    let mut listed = BTreeSet::new();
    let mut in_ws = false;
    let lines: Vec<&str> = cargo_text.lines().collect();
    let mut i = 0usize;
    while i < lines.len() {
        let line = strip_toml_comment(lines[i]).trim();
        i += 1;
        if line.starts_with('[') && line.ends_with(']') {
            in_ws = line == "[workspace]";
            continue;
        }
        if !in_ws {
            continue;
        }
        if let Some((k, v_start)) = line.split_once('=') {
            let key = k.trim();
            if key == "members" || key == "exclude" {
                let mut val = v_start.trim().to_string();
                if val.starts_with('[') && !val.ends_with(']') {
                    while i < lines.len() {
                        let next_line = strip_toml_comment(lines[i]).trim();
                        i += 1;
                        if next_line.is_empty() {
                            continue;
                        }
                        val.push(' ');
                        val.push_str(next_line);
                        if next_line.ends_with(']') {
                            break;
                        }
                    }
                }
                if let Ok(arr) = parse_toml_string_array(&val) {
                    for item in arr {
                        listed.insert(item);
                    }
                }
            }
        }
    }

    let mut orphans = Vec::new();
    let Ok(entries) = fs::read_dir(&crates_dir) else {
        return orphans;
    };
    for e in entries.flatten() {
        let path = e.path();
        if path.is_dir() && path.join("Cargo.toml").is_file() {
            let rel = normalize_rel(repo_root, &path);
            if !listed.contains(&rel) {
                orphans.push(rel);
            }
        }
    }
    orphans.sort();
    orphans
}

pub fn check_all_manifests(repo_root: &Path) -> Result<ProofStats, Vec<String>> {
    let mut errors = Vec::new();
    let global_path = repo_root.join("formal").join("proof-manifest.toml");
    let mut manifests_loaded = 0usize;
    let mut max_unbound = 0i64;
    let mut max_orphans = 0i64;
    let mut entries: Vec<(String, PathBuf, ManifestEntry)> = Vec::new();

    if !global_path.is_file() {
        errors.push(format!("manifest missing: {}", global_path.display()));
    } else {
        let text = match fs::read_to_string(&global_path) {
            Ok(t) => t,
            Err(e) => return Err(vec![format!("read {}: {e}", global_path.display())]),
        };
        match parse_manifest_toml(&text, true, "formal/proof-manifest.toml") {
            Ok(pm) => {
                manifests_loaded += 1;
                match pm.max_unbound {
                    Some(n) => max_unbound = n,
                    None => errors.push("ratchet.max_unbound_proofs missing".to_string()),
                }
                match pm.max_orphans {
                    Some(n) => max_orphans = n,
                    None => errors.push("ratchet.max_orphan_crates missing".to_string()),
                }
                for e in pm.entries {
                    entries.push((
                        "formal/proof-manifest.toml".to_string(),
                        repo_root.to_path_buf(),
                        e,
                    ));
                }
            }
            Err(mut errs) => errors.append(&mut errs),
        }
    }

    let dropin_dir = repo_root.join("formal").join("proof-manifest.d");
    if dropin_dir.is_dir() {
        let mut frags: Vec<PathBuf> = fs::read_dir(&dropin_dir)
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_file() && p.extension().and_then(|x| x.to_str()) == Some("toml"))
            .collect();
        frags.sort();
        for frag in frags {
            let label = normalize_rel(repo_root, &frag);
            let Ok(text) = fs::read_to_string(&frag) else {
                errors.push(format!("failed to read {label}"));
                continue;
            };
            match parse_manifest_toml(&text, false, &label) {
                Ok(pm) => {
                    manifests_loaded += 1;
                    for e in pm.entries {
                        entries.push((label.clone(), repo_root.to_path_buf(), e));
                    }
                }
                Err(mut errs) => errors.append(&mut errs),
            }
        }
    }

    for cfrag in discover_crate_manifests(repo_root) {
        let label = normalize_rel(repo_root, &cfrag);
        let Ok(text) = fs::read_to_string(&cfrag) else {
            errors.push(format!("failed to read {label}"));
            continue;
        };
        let base_dir = cfrag.parent().unwrap_or(repo_root).to_path_buf();
        match parse_manifest_toml(&text, false, &label) {
            Ok(pm) => {
                manifests_loaded += 1;
                for e in pm.entries {
                    entries.push((label.clone(), base_dir.clone(), e));
                }
            }
            Err(mut errs) => errors.append(&mut errs),
        }
    }

    let on_disk_files: BTreeSet<String> = discover_proof_files(repo_root)
        .into_iter()
        .map(|p| normalize_rel(repo_root, &p))
        .collect();

    let mut seen_proofs = BTreeSet::new();
    let mut unbound_proofs = 0usize;
    let mut symbols_checked = 0usize;
    let mut constants_checked = 0usize;
    let mut cleaned_cache: BTreeMap<PathBuf, String> = BTreeMap::new();
    let mut const_cache: BTreeMap<PathBuf, BTreeMap<String, Vec<i128>>> = BTreeMap::new();

    for (source, base_dir, entry) in &entries {
        let Some(raw_proof) = entry.proof.as_deref().filter(|s| !s.is_empty()) else {
            errors.push(format!("{source}: entry missing non-empty proof"));
            continue;
        };
        let proof_rel = resolve_rel(repo_root, base_dir, raw_proof);
        if !seen_proofs.insert(proof_rel.clone()) {
            errors.push(format!(
                "duplicate manifest entry for proof: {proof_rel} (in {source})"
            ));
            continue;
        }
        let proof_path = repo_root.join(&proof_rel);
        if !proof_path.is_file() {
            errors.push(format!(
                "stale manifest entry (proof file missing): {proof_rel}"
            ));
            continue;
        }
        match entry.binding.as_deref() {
            Some(b) if VALID_BINDINGS.contains(&b) => {}
            other => errors.push(format!("{proof_rel}: invalid binding {other:?}")),
        }
        for cerr in &entry.constant_errors {
            errors.push(format!("{proof_rel}: {cerr}"));
        }

        let target_rels: Vec<String> = entry
            .targets
            .iter()
            .map(|t| resolve_rel(repo_root, base_dir, t))
            .collect();
        let mut target_paths = Vec::new();
        for t_rel in &target_rels {
            let tp = repo_root.join(t_rel);
            if !tp.is_file() {
                errors.push(format!("{proof_rel}: target file missing: {t_rel}"));
            } else {
                target_paths.push(tp);
            }
        }
        if entry.targets.is_empty() {
            unbound_proofs += 1;
            if entry.binding.as_deref() != Some("model-bound") {
                errors.push(format!(
                    "{proof_rel}: unbound entry with empty targets must be model-bound"
                ));
            }
            continue;
        }

        for tp in &target_paths {
            if !cleaned_cache.contains_key(tp) {
                let raw = fs::read_to_string(tp).unwrap_or_default();
                cleaned_cache.insert(tp.clone(), strip_rust_comments(&raw));
            }
        }
        for sym in &entry.symbols {
            symbols_checked += 1;
            let found = target_paths.iter().any(|tp| {
                cleaned_cache
                    .get(tp)
                    .is_some_and(|text| has_rust_symbol(text, sym))
            });
            if !found {
                errors.push(format!(
                    "{proof_rel}: symbol '{sym}' not defined as a Rust item in targets {target_rels:?}"
                ));
            }
        }

        if !entry.constants.is_empty() {
            if !const_cache.contains_key(&proof_path) {
                let raw = fs::read_to_string(&proof_path).unwrap_or_default();
                let map = if proof_path.extension().and_then(|e| e.to_str()) == Some("lean") {
                    extract_lean_consts(&strip_lean_comments(&raw))
                } else {
                    extract_rust_consts(&strip_rust_comments(&raw))
                };
                const_cache.insert(proof_path.clone(), map);
            }
            for tp in &target_paths {
                if !const_cache.contains_key(tp) {
                    let raw = cleaned_cache.get(tp).cloned().unwrap_or_default();
                    const_cache.insert(tp.clone(), extract_rust_consts(&raw));
                }
            }
            for (cname, expected) in &entry.constants {
                constants_checked += 1;
                match const_cache
                    .get(&proof_path)
                    .and_then(|m| m.get(cname))
                {
                    None => errors.push(format!(
                        "{proof_rel}: mirrored constant '{cname}' not found in proof file"
                    )),
                    Some(vals) if !vals.contains(expected) => errors.push(format!(
                        "{proof_rel}: constant '{cname}' drift in proof file: expected {expected}, found {vals:?}"
                    )),
                    Some(_) => {}
                }
                let mut matched = false;
                let mut mismatched = Vec::new();
                for tp in &target_paths {
                    if let Some(vals) = const_cache.get(tp).and_then(|m| m.get(cname)) {
                        if vals.contains(expected) {
                            matched = true;
                            break;
                        }
                        mismatched.extend(vals.iter().copied());
                    }
                }
                if !matched {
                    if mismatched.is_empty() {
                        errors.push(format!(
                            "{proof_rel}: mirrored constant '{cname}' not found in targets {target_rels:?}"
                        ));
                    } else {
                        errors.push(format!(
                            "{proof_rel}: constant '{cname}' drift in targets {target_rels:?}: expected {expected}, found {mismatched:?}"
                        ));
                    }
                }
            }
        }
    }

    for rel in on_disk_files.difference(&seen_proofs) {
        errors.push(format!(
            "uncovered proof file (missing from manifest): {rel}"
        ));
    }

    if (unbound_proofs as i64) > max_unbound {
        errors.push(format!(
            "unbound proof count {unbound_proofs} exceeds ratchet.max_unbound_proofs ({max_unbound})"
        ));
    }

    let orphans = discover_orphan_crates(repo_root);
    if (orphans.len() as i64) > max_orphans {
        errors.push(format!(
            "orphan crate count {} exceeds ratchet.max_orphan_crates ({max_orphans}): {orphans:?}",
            orphans.len()
        ));
    }

    if errors.is_empty() {
        Ok(ProofStats {
            proofs_on_disk: on_disk_files.len(),
            manifest_entries: entries.len(),
            manifests_loaded,
            unbound_proofs,
            orphan_crates: orphans.len(),
            symbols_checked,
            constants_checked,
        })
    } else {
        Err(errors)
    }
}

fn parse_json_str(json: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let pos = json.find(&needle)?;
    let rest = json[pos + needle.len()..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    let inner = rest.strip_prefix('"')?;
    let end = inner.find('"')?;
    Some(inner[..end].to_string())
}

fn parse_json_f64(json: &str, key: &str) -> Option<f64> {
    let needle = format!("\"{key}\"");
    let pos = json.find(&needle)?;
    let rest = json[pos + needle.len()..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    let end = rest
        .find(|c: char| !(c.is_ascii_digit() || c == '.' || c == '-'))
        .unwrap_or(rest.len());
    rest[..end].parse::<f64>().ok()
}

fn parse_json_usize(json: &str, key: &str) -> Option<usize> {
    let needle = format!("\"{key}\"");
    let pos = json.find(&needle)?;
    let rest = json[pos + needle.len()..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    let end = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    rest[..end].parse::<usize>().ok()
}

fn parse_tcb_summary(stdout: &str) -> Result<(f64, f64, usize), String> {
    for line in stdout.lines() {
        let Some(rest) = line.strip_prefix("Summary: pure-safe=") else {
            continue;
        };
        let paren_start = rest
            .find('(')
            .ok_or_else(|| format!("malformed TCB summary: {line}"))?;
        let pct_end = rest[paren_start + 1..]
            .find('%')
            .ok_or_else(|| format!("malformed TCB pct: {line}"))?;
        let pure_safe_pct = rest[paren_start + 1..paren_start + 1 + pct_end]
            .parse::<f64>()
            .map_err(|e| format!("bad pure_safe_pct in '{line}': {e}"))?;
        let tcb_pct = ((100.0 - pure_safe_pct) * 10.0).round() / 10.0;
        let uefi_part = rest
            .split("hardware-uefi=")
            .nth(1)
            .ok_or_else(|| format!("missing hardware-uefi in '{line}'"))?;
        let tok_paren = uefi_part
            .find('(')
            .ok_or_else(|| format!("missing unsafe token count in '{line}'"))?;
        let tok_str = uefi_part[tok_paren + 1..]
            .split_whitespace()
            .next()
            .ok_or_else(|| format!("empty unsafe token count in '{line}'"))?;
        let unsafe_tokens = tok_str
            .parse::<usize>()
            .map_err(|e| format!("bad unsafe token count in '{line}': {e}"))?;
        return Ok((pure_safe_pct, tcb_pct, unsafe_tokens));
    }
    Err(format!("could not parse TCB summary line from:\n{stdout}"))
}

pub fn check_proof_ratchet(repo_root: &Path) -> Result<RatchetReport, Vec<String>> {
    let ratchet_path = repo_root.join("formal").join("proof-ratchet.json");
    let baseline = match fs::read_to_string(&ratchet_path) {
        Ok(t) => t,
        Err(e) => return Err(vec![format!("read {}: {e}", ratchet_path.display())]),
    };
    let mut errors = Vec::new();
    match parse_json_str(&baseline, "schema").as_deref() {
        Some(SCHEMA_V2) => {}
        other => errors.push(format!(
            "unexpected ratchet schema {other:?} (expected {SCHEMA_V2:?})"
        )),
    }

    let crates_dir = repo_root.join("crates");
    let mut crate_rs = BTreeSet::new();
    collect_files_recursive(&crates_dir, "rs", &mut crate_rs);

    let mut kani_harnesses = 0usize;
    let mut kani_assumes = 0usize;
    let mut loom_tests = 0usize;
    let mut loom_ungated_files = 0usize;
    let mut host_tests = 0usize;

    for path in crate_rs {
        if is_xtask_crate(&crates_dir, &path) {
            continue;
        }
        if let Ok(rel) = path.strip_prefix(&crates_dir)
            && rel
                .components()
                .nth(1)
                .is_some_and(|c| c.as_os_str() == "proofs")
        {
            continue;
        }
        let raw = fs::read_to_string(&path).unwrap_or_default();
        let cleaned = strip_rust_comments_and_strings(&raw);
        kani_harnesses += count_kani_proof_attrs(&cleaned);
        kani_assumes += count_substring_boundary(&cleaned, "kani::assume");
        loom_tests += count_substring_boundary(&cleaned, "loom::model");
        host_tests += cleaned.matches("#[test]").count();
        if cleaned.contains("loom::") && !has_loom_cfg_gate(&cleaned) {
            loom_ungated_files += 1;
        }
    }

    let mut verus_proof_fns = 0usize;
    let mut verus_escapes = 0usize;
    let mut lean_theorems = 0usize;
    let mut lean_escapes = 0usize;

    for path in discover_proof_files(repo_root) {
        let raw = fs::read_to_string(&path).unwrap_or_default();
        match path.extension().and_then(|e| e.to_str()) {
            Some("rs") => {
                let cleaned = strip_rust_comments_and_strings(&raw);
                verus_proof_fns += count_verus_proof_fns(&cleaned);
                verus_escapes += count_word_matches(
                    &cleaned,
                    &["assume", "admit", "external_body", "unsafe", "axiom"],
                );
            }
            Some("lean") => {
                let cleaned = strip_lean_comments(&raw);
                lean_theorems += count_lean_theorems(&cleaned);
                lean_escapes += count_word_matches(
                    &cleaned,
                    &[
                        "sorry",
                        "admit",
                        "axiom",
                        "unsafe",
                        "implemented_by",
                        "extern",
                        "sorryAx",
                        "ofReduceBool",
                        "trustCompiler",
                    ],
                );
            }
            _ => {}
        }
    }

    let tcb_out = Command::new("bash")
        .arg(repo_root.join("hack").join("tcb-unsafe-audit.sh"))
        .current_dir(repo_root)
        .output()
        .map_err(|e| vec![format!("failed to invoke hack/tcb-unsafe-audit.sh: {e}")])?;
    if !tcb_out.status.success() {
        return Err(vec![format!(
            "hack/tcb-unsafe-audit.sh failed: {}",
            String::from_utf8_lossy(&tcb_out.stderr)
        )]);
    }
    let (pure_safe_pct, tcb_pct, uefi_unsafe_tokens) =
        parse_tcb_summary(&String::from_utf8_lossy(&tcb_out.stdout)).map_err(|e| vec![e])?;

    for (key, now) in [
        ("verus_proof_fns", verus_proof_fns),
        ("kani_harnesses", kani_harnesses),
        ("loom_tests", loom_tests),
        ("lean_theorems", lean_theorems),
        ("host_tests", host_tests),
    ] {
        match parse_json_usize(&baseline, key) {
            Some(floor) if now < floor => {
                errors.push(format!("{key} regressed: {now} < {floor}"));
            }
            Some(_) => {}
            None => errors.push(format!("baseline missing {key}")),
        }
    }
    for (key, cap_key, now) in [
        ("verus_escapes", "max_verus_escapes", verus_escapes),
        ("kani_assumes", "max_kani_assumes", kani_assumes),
        ("lean_escapes", "max_lean_escapes", lean_escapes),
        (
            "loom_ungated_files",
            "max_loom_ungated_files",
            loom_ungated_files,
        ),
        (
            "uefi_unsafe_tokens",
            "max_uefi_unsafe_tokens",
            uefi_unsafe_tokens,
        ),
    ] {
        match parse_json_usize(&baseline, cap_key) {
            Some(cap) if now > cap => {
                errors.push(format!("{key} exceeded {cap_key}: {now} > {cap}"));
            }
            Some(_) => {}
            None => errors.push(format!("baseline missing {cap_key}")),
        }
    }
    match parse_json_f64(&baseline, "min_pure_safe_pct") {
        Some(min_safe) if pure_safe_pct < min_safe => {
            errors.push(format!(
                "pure_safe_pct regressed: {pure_safe_pct:.1}% < {min_safe:.1}%"
            ));
        }
        Some(_) => {}
        None => errors.push("baseline missing min_pure_safe_pct".to_string()),
    }
    match parse_json_f64(&baseline, "max_tcb_pct") {
        Some(max_tcb) if tcb_pct > max_tcb => {
            errors.push(format!(
                "tcb_pct exceeded max_tcb_pct: {tcb_pct:.1}% > {max_tcb:.1}%"
            ));
        }
        Some(_) => {}
        None => errors.push("baseline missing max_tcb_pct".to_string()),
    }

    if errors.is_empty() {
        Ok(RatchetReport {
            verus_proof_fns,
            kani_harnesses,
            loom_tests,
            lean_theorems,
            host_tests,
            verus_escapes,
            kani_assumes,
            lean_escapes,
            loom_ungated_files,
            pure_safe_pct,
            tcb_pct,
            uefi_unsafe_tokens,
        })
    } else {
        Err(errors)
    }
}

pub fn run_command(mut cmd: Command, label: &str) -> Result<(), String> {
    let status = cmd
        .status()
        .map_err(|e| format!("{label}: failed to spawn: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("{label}: exited with {status}"))
    }
}

fn resolve_git_hooks_dir(repo_root: &Path) -> Result<PathBuf, String> {
    let dot_git = repo_root.join(".git");
    if dot_git.is_dir() {
        return Ok(dot_git.join("hooks"));
    }
    if dot_git.is_file() {
        let text = fs::read_to_string(&dot_git)
            .map_err(|e| format!("failed to read {}: {e}", dot_git.display()))?;
        if let Some(gitdir) = text.trim().strip_prefix("gitdir:") {
            let gd = clean_path(&repo_root.join(gitdir.trim()));
            return Ok(gd.join("hooks"));
        }
    }
    Err(format!(
        "no .git directory or file under {}",
        repo_root.display()
    ))
}

pub fn install_pre_commit_hook(
    repo_root: &Path,
    dry_run: bool,
    force: bool,
) -> Result<PathBuf, String> {
    let hooks_dir = resolve_git_hooks_dir(repo_root)?;
    let hook_path = hooks_dir.join("pre-commit");
    if hook_path.exists() && !force && !dry_run {
        return Err(format!(
            "hook already exists at {} (pass --force to overwrite)",
            hook_path.display()
        ));
    }
    let body = "#!/usr/bin/env bash\n\
                set -euo pipefail\n\
                exec cargo run --manifest-path crates/xtask/Cargo.toml -- check\n";
    if dry_run {
        return Ok(hook_path);
    }
    fs::create_dir_all(&hooks_dir)
        .map_err(|e| format!("failed to create {}: {e}", hooks_dir.display()))?;
    fs::write(&hook_path, body)
        .map_err(|e| format!("failed to write {}: {e}", hook_path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::Permissions::from_mode(0o755);
        fs::set_permissions(&hook_path, perms)
            .map_err(|e| format!("failed to chmod {}: {e}", hook_path.display()))?;
    }
    Ok(hook_path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static COUNTER: AtomicUsize = AtomicUsize::new(0);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(prefix: &str) -> Self {
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "philia-xtask-test-{prefix}-{}-{id}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).expect("create tempdir");
            Self(dir)
        }

        fn write(&self, rel: &str, content: &str) {
            let path = self.0.join(rel);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).expect("create parent");
            }
            fs::write(path, content).expect("write file");
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn seed_min_repo(tmp: &TempDir) {
        tmp.write(
            "Cargo.toml",
            "[workspace]\nmembers = [\"crates/demo\"]\nexclude = [\"crates/xtask\"]\n",
        );
        tmp.write(
            "formal/proof-manifest.toml",
            "[ratchet]\nmax_unbound_proofs = 0\nmax_orphan_crates = 0\n",
        );
        tmp.write(
            "crates/demo/Cargo.toml",
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n",
        );
        tmp.write(
            "crates/demo/src/lib.rs",
            "pub const LIMIT: usize = 1 << 12;\npub fn run() {}\n",
        );
    }

    #[test]
    fn parse_int_expressions() {
        assert_eq!(parse_simple_int("4096"), Some(4096));
        assert_eq!(parse_simple_int("1usize << 12"), Some(4096));
        assert_eq!(parse_simple_int("(1 + 3) * 4u32"), Some(16));
        assert_eq!(parse_simple_int("0x10_00"), Some(4096));
        assert_eq!(parse_simple_int("not_an_int"), None);
        let snippet = "}\n#[cfg(attr = \"x\")]\npub const MAX_BLS_PATH_BYTES: usize = 1024;\n";
        assert_eq!(
            extract_rust_consts(&strip_rust_comments(snippet)).get("MAX_BLS_PATH_BYTES"),
            Some(&vec![1024])
        );
        assert_eq!(count_kani_proof_attrs("#[ kani::proof ]\nfn h() {}"), 1);
    }

    #[test]
    fn dual_mode_discovery_passes_and_excludes_xtask() {
        let tmp = TempDir::new("dual");
        seed_min_repo(&tmp);
        tmp.write(
            "crates/demo/proofs/verus/demo_inv.rs",
            "pub spec const LIMIT: usize = 4096;\nproof fn ok() {}\n",
        );
        tmp.write(
            "crates/demo/proofs/lean/Demo.lean",
            "def LIMIT : Nat := 4096\ntheorem ok : True := trivial\n",
        );
        tmp.write(
            "crates/demo/proofs/manifest.toml",
            "[[entry]]\n\
             proof = \"verus/demo_inv.rs\"\n\
             targets = [\"../src/lib.rs\"]\n\
             symbols = [\"run\"]\n\
             constants = { LIMIT = 4096 }\n\
             binding = \"model-bound\"\n\n\
             [[entry]]\n\
             proof = \"lean/Demo.lean\"\n\
             targets = [\"../src/lib.rs\"]\n\
             symbols = [\"run\"]\n\
             constants = { LIMIT = 4096 }\n\
             binding = \"extracted\"\n",
        );
        tmp.write(
            "crates/xtask/proofs/verus/should_ignore.rs",
            "proof fn ignored() { assume(false); }\n",
        );

        let stats = check_all_manifests(&tmp.0).expect("should pass");
        assert_eq!(stats.proofs_on_disk, 2);
        assert_eq!(stats.manifest_entries, 2);
        assert_eq!(stats.symbols_checked, 2);
        assert_eq!(stats.constants_checked, 2);
        assert_eq!(stats.unbound_proofs, 0);
        assert_eq!(stats.orphan_crates, 0);
    }

    #[test]
    fn catches_constant_drift_and_missing_symbol() {
        let tmp = TempDir::new("drift");
        seed_min_repo(&tmp);
        tmp.write(
            "crates/demo/proofs/verus/demo_inv.rs",
            "pub spec const LIMIT: usize = 2048;\n",
        );
        tmp.write(
            "crates/demo/proofs/manifest.toml",
            "[[entry]]\n\
             proof = \"verus/demo_inv.rs\"\n\
             targets = [\"../src/lib.rs\"]\n\
             symbols = [\"missing_fn\"]\n\
             constants = { LIMIT = 4096 }\n\
             binding = \"model-bound\"\n",
        );

        let errs = check_all_manifests(&tmp.0).expect_err("should fail");
        assert!(errs.iter().any(|e| e.contains("missing_fn")));
        assert!(errs.iter().any(|e| e.contains("drift in proof file")));
    }

    #[test]
    fn catches_uncovered_and_orphan_crate() {
        let tmp = TempDir::new("orphan");
        seed_min_repo(&tmp);
        tmp.write("formal/verus/unregistered.rs", "proof fn x() {}\n");
        tmp.write("crates/rogue/Cargo.toml", "[package]\nname = \"rogue\"\n");
        let errs = check_all_manifests(&tmp.0).expect_err("should fail");
        assert!(errs.iter().any(|e| e.contains("uncovered proof file")));
        assert!(errs.iter().any(|e| e.contains("orphan crate count")));
    }

    #[test]
    fn strip_comments_and_strings_hides_escapes() {
        let rs =
            "// assume\n/* unsafe */\nlet s = \"admit axiom\";\nlet r = r#\"external_body\"#;\n";
        let cleaned = strip_rust_comments_and_strings(rs);
        assert_eq!(
            count_word_matches(
                &cleaned,
                &["assume", "admit", "external_body", "unsafe", "axiom"]
            ),
            0
        );
        let lean = "/- outer /- sorry -/ still -/\n-- axiom\ntheorem t : True := trivial\n";
        let lclean = strip_lean_comments(lean);
        assert_eq!(count_lean_theorems(&lclean), 1);
        assert_eq!(count_word_matches(&lclean, &["sorry", "axiom", "admit"]), 0);
    }

    #[test]
    fn hook_install_dry_run_write_and_force() {
        let tmp = TempDir::new("hooks");
        fs::create_dir_all(tmp.0.join(".git/hooks")).expect("mkdir hooks");
        let planned = install_pre_commit_hook(&tmp.0, true, false).expect("dry-run");
        assert!(!planned.exists());

        let written = install_pre_commit_hook(&tmp.0, false, false).expect("install");
        assert!(written.is_file());
        assert!(install_pre_commit_hook(&tmp.0, false, false).is_err());
        let forced = install_pre_commit_hook(&tmp.0, false, true).expect("force");
        assert_eq!(forced, written);
    }
}
