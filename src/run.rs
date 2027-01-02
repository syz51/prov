//! `rf.run/1`: recording a command's run, verifying a record, and rerunning it.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::compare::{self, Kind, Tolerance};
use crate::finding::{Finding, Report, Severity};
use crate::hash::{hash_file, hex, is_sha256, sha256_bytes, short};
use crate::manifest::check_schema;
use crate::walk::{EntryKind, Filter, walk};

pub const SCHEMA: &str = "rf.run/1";

/// Environment variables recorded by default; a trailing `*` matches a prefix.
pub const DEFAULT_ENV: &[&str] = &[
    "PATH",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "LC_NUMERIC",
    "TZ",
    "SOURCE_DATE_EPOCH",
    "PYTHONHASHSEED",
    "PYTHONPATH",
    "PYTHONUTF8",
    "PYTHONDONTWRITEBYTECODE",
    "VIRTUAL_ENV",
    "CONDA_PREFIX",
    "UV_*",
    "CUDA_VISIBLE_DEVICES",
    "OMP_NUM_THREADS",
    "MKL_NUM_THREADS",
    "OPENBLAS_NUM_THREADS",
    "NUMEXPR_NUM_THREADS",
    "RAYON_NUM_THREADS",
    "HF_HUB_OFFLINE",
    "HF_DATASETS_OFFLINE",
    "TRANSFORMERS_OFFLINE",
];

/// A name whose upper-cased form contains one of these is treated as a secret
/// (`PASS` covers `PASSWORD`, `PASSWD` and `PASSPHRASE`).
pub const SECRET_MARKERS: &[&str] = &[
    "KEY",
    "TOKEN",
    "SECRET",
    "PASS",
    "AUTH",
    "COOKIE",
    "CREDENTIAL",
    "PRIVATE",
];

/// Markers too short to match inside words: they count only as a whole `_`/`-`-separated
/// part of the name, so `MYSQL_PWD` and `GITHUB_PAT` are secrets but `PATH` is not.
pub const SECRET_WORDS: &[&str] = &["PAT", "PWD"];

/// Stored in place of a value that looked like a secret.
pub const REDACTED: &str = "REDACTED";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum TreeEntry {
    File {
        path: String,
        bytes: u64,
        sha256: String,
    },
    Symlink {
        path: String,
        target: String,
    },
}

impl TreeEntry {
    fn path(&self) -> &str {
        match self {
            TreeEntry::File { path, .. } | TreeEntry::Symlink { path, .. } => path,
        }
    }
}

/// The state of a declared input or output path at one moment.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum Snapshot {
    File {
        bytes: u64,
        sha256: String,
    },
    /// `sha256` is the tree digest: SHA-256 of one line per entry, in path order,
    /// `F <sha256> <bytes> <path>\n` or `L <target> <path>\n`.
    Dir {
        bytes: u64,
        sha256: String,
        files: Vec<TreeEntry>,
        /// Paths relative to the directory that were left out (prov's state directory).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        excluded: Vec<String>,
    },
    Missing,
    Unreadable {
        error: String,
    },
}

impl Snapshot {
    pub fn sha256(&self) -> Option<&str> {
        match self {
            Snapshot::File { sha256, .. } | Snapshot::Dir { sha256, .. } => Some(sha256),
            _ => None,
        }
    }

    fn describe(&self) -> String {
        match self {
            Snapshot::File { bytes, sha256 } => format!("file {} ({bytes} bytes)", short(sha256)),
            Snapshot::Dir { files, sha256, .. } => {
                format!("directory {} ({} entries)", short(sha256), files.len())
            }
            Snapshot::Missing => "missing".to_owned(),
            Snapshot::Unreadable { error } => format!("unreadable ({error})"),
        }
    }

    /// The paths a directory snapshot left out, to apply again when it is re-taken.
    pub fn excluded(&self) -> &[String] {
        match self {
            Snapshot::Dir { excluded, .. } => excluded,
            _ => &[],
        }
    }

    fn sha256s(&self) -> Vec<&str> {
        match self {
            Snapshot::File { sha256, .. } => vec![sha256],
            Snapshot::Dir { sha256, files, .. } => std::iter::once(sha256.as_str())
                .chain(files.iter().filter_map(|f| match f {
                    TreeEntry::File { sha256, .. } => Some(sha256.as_str()),
                    TreeEntry::Symlink { .. } => None,
                }))
                .collect(),
            _ => Vec::new(),
        }
    }
}

/// Resolves `.` and `..` without touching the file system.
fn lexical(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            c => out.push(c),
        }
    }
    out
}

fn canonical_or_lexical(p: &Path) -> PathBuf {
    p.canonicalize().unwrap_or_else(|_| lexical(p))
}

/// The members of `skip` that lie strictly inside the directory `dir`, relative to it.
pub fn exclusions(dir: &Path, skip: &[PathBuf]) -> Vec<String> {
    let Ok(dir) = dir.canonicalize() else {
        return Vec::new();
    };
    let mut out: Vec<String> = skip
        .iter()
        .filter_map(|s| {
            let rel = canonical_or_lexical(s)
                .strip_prefix(&dir)
                .ok()?
                .to_path_buf();
            let rel = rel.to_str()?.replace('\\', "/");
            (!rel.is_empty()).then_some(rel)
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Snapshots a path, following a symlink at the path itself but not inside directories.
/// In a directory, the relative paths in `excluded` are left out.
pub fn snapshot(path: &Path, excluded: &[String]) -> Snapshot {
    let meta = match fs::metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Snapshot::Missing,
        Err(e) => {
            return Snapshot::Unreadable {
                error: e.to_string(),
            };
        }
    };
    if meta.is_file() {
        return match hash_file(path) {
            Ok((bytes, sha256)) => Snapshot::File { bytes, sha256 },
            Err(e) => Snapshot::Unreadable {
                error: e.to_string(),
            },
        };
    }
    if !meta.is_dir() {
        return Snapshot::Unreadable {
            error: "not a regular file or directory".to_owned(),
        };
    }
    let patterns: Vec<String> = excluded
        .iter()
        .map(|r| format!("/{}", globset::escape(r)))
        .collect();
    let filter = match Filter::new(&[], &patterns, 0) {
        Ok(f) => f,
        Err(e) => {
            return Snapshot::Unreadable {
                error: format!("{e:#}"),
            };
        }
    };
    let walked = match walk(path, &filter, false) {
        Ok(w) => w,
        Err(e) => {
            return Snapshot::Unreadable {
                error: format!("{e:#}"),
            };
        }
    };
    if let Some(e) = walked.errors.first() {
        return Snapshot::Unreadable {
            error: format!("{}: {}", e.path, e.reason),
        };
    }
    use rayon::prelude::*;
    let entries: Result<Vec<TreeEntry>, String> = walked
        .entries
        .par_iter()
        .map(|e| match &e.kind {
            EntryKind::Symlink { target } => Ok(TreeEntry::Symlink {
                path: e.rel.clone(),
                target: target.clone(),
            }),
            EntryKind::File { .. } => hash_file(&e.abs)
                .map(|(bytes, sha256)| TreeEntry::File {
                    path: e.rel.clone(),
                    bytes,
                    sha256,
                })
                .map_err(|err| format!("{}: {err}", e.rel)),
        })
        .collect();
    let files = match entries {
        Ok(f) => f,
        Err(error) => return Snapshot::Unreadable { error },
    };
    let mut h = Sha256::new();
    let mut bytes = 0;
    for f in &files {
        match f {
            TreeEntry::File {
                path,
                bytes: b,
                sha256,
            } => {
                bytes += b;
                h.update(format!("F {sha256} {b} {path}\n"));
            }
            TreeEntry::Symlink { path, target } => h.update(format!("L {target} {path}\n")),
        }
    }
    Snapshot::Dir {
        bytes,
        sha256: hex(&h.finalize()),
        files,
        excluded: excluded.to_vec(),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InputEntry {
    /// As declared; relative paths resolve against the record's `cwd`.
    pub path: String,
    /// State before the run.
    pub state: Snapshot,
    pub modified_by_run: bool,
    /// State after the run, when it differs from `state`.
    #[serde(default)]
    pub after: Option<Snapshot>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutputEntry {
    pub path: String,
    /// State before the run (`missing` when the run created it).
    pub before: Snapshot,
    /// State after the run.
    pub state: Snapshot,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExitInfo {
    pub success: bool,
    pub code: Option<i32>,
    pub signal: Option<i32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StreamInfo {
    pub bytes: u64,
    pub sha256: String,
    /// File holding the stream, relative to the record's directory; null when not stored.
    pub path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProgramInfo {
    pub path: String,
    pub bytes: u64,
    pub sha256: String,
}

/// The state of a record file. While the command runs, the file is a placeholder holding
/// `"status": "incomplete"` and no other run fields; `read_record` refuses it. A finished
/// record says `"status": "complete"` (since prov 0.1.2); records written before then have
/// no `status` and read as complete.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RecordStatus {
    #[default]
    Complete,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunRecord {
    pub schema: String,
    pub id: String,
    #[serde(default)]
    pub status: RecordStatus,
    pub name: String,
    pub tool: String,
    pub tool_version: String,
    /// The command as run, with values that looked like secrets replaced by `REDACTED`.
    pub argv: Vec<String>,
    /// Indices into `argv` of the arguments that were redacted.
    #[serde(default)]
    pub argv_redacted: Vec<usize>,
    pub cwd: String,
    pub started_at: String,
    pub ended_at: String,
    pub duration_ms: u64,
    pub exit: ExitInfo,
    pub env: BTreeMap<String, String>,
    /// Names of variables the allowlist matched but that were dropped as possible secrets.
    pub env_redacted: Vec<String>,
    pub env_allowlist: Vec<String>,
    pub git: Value,
    /// Tool name to the first line of its version output; null when it could not be run.
    pub tools: BTreeMap<String, Option<String>>,
    pub program: Option<ProgramInfo>,
    pub inputs: Vec<InputEntry>,
    pub outputs: Vec<OutputEntry>,
    pub stdout: StreamInfo,
    pub stderr: StreamInfo,
    pub findings: Vec<Finding>,
    #[serde(default)]
    pub rerun_of: Option<String>,
}

pub fn is_secret_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    SECRET_MARKERS.iter().any(|m| upper.contains(m))
        || upper
            .split(|c: char| !c.is_ascii_alphanumeric())
            .any(|w| SECRET_WORDS.contains(&w))
}

/// True for values such as `https://user:pass@host/` that embed credentials in a URL.
fn has_url_credentials(value: &str) -> bool {
    value.split("://").skip(1).any(|rest| {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        authority.contains('@')
    })
}

/// Replaces the user-info part of every URL in `value` with `REDACTED`.
fn redact_url_credentials(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut rest = value;
    while let Some(i) = rest.find("://") {
        out.push_str(&rest[..i + 3]);
        rest = &rest[i + 3..];
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        if let Some(at) = rest[..end].rfind('@') {
            out.push_str(REDACTED);
            rest = &rest[at..];
        }
    }
    out.push_str(rest);
    out
}

/// Words that make a command-line option a secret (`--token`, `--password`). Options
/// match by whole word, unlike environment names, so `--author` and `--passes` keep their
/// values. `KEY` is not here: see [`option_secrecy`].
const SECRET_OPTION_WORDS: &[&str] = &[
    "TOKEN",
    "SECRET",
    "PASS",
    "PASSWORD",
    "PASSWD",
    "PASSPHRASE",
    "PWD",
    "PAT",
    "AUTH",
    "AUTHORIZATION",
    "COOKIE",
    "CREDENTIAL",
    "CREDENTIALS",
];

/// Words that, right before `KEY`, name a lookup key rather than a secret one
/// (`--sort-key`, `--primary-key`).
const LOOKUP_KEY_QUALIFIERS: &[&str] = &[
    "SORT",
    "PRIMARY",
    "FOREIGN",
    "PARTITION",
    "GROUP",
    "JOIN",
    "LOOKUP",
    "INDEX",
    "CACHE",
    "DEDUP",
    "MERGE",
    "SPLIT",
    "ID",
    "RECORD",
    "ROW",
    "COLUMN",
    "FIELD",
    "CITE",
    "CITATION",
    "PAPER",
];

/// Prefixes of well-known credential formats. An argument that starts with one, followed
/// by token characters holding a random-looking run, is a secret wherever it appears.
const SECRET_VALUE_PREFIXES: &[&str] = &[
    "sk-",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "glpat-",
    "xoxb-",
    "xoxp-",
    "xapp-",
    "hf_",
    "npm_",
    "pypi-",
    "AKIA",
    "AIza",
];

fn token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '-'
}

/// True for a value in a well-known credential format: a PEM private key or a token with a
/// prefix from [`SECRET_VALUE_PREFIXES`].
fn known_secret_value(value: &str) -> bool {
    value.starts_with("-----BEGIN")
        || SECRET_VALUE_PREFIXES.iter().any(|p| {
            value
                .strip_prefix(p)
                .is_some_and(|rest| rest.chars().all(token_char) && has_random_run(rest))
        })
}

/// True if `value` holds a run of at least 16 letters and digits that has both, as random
/// tokens do and slugs, dates and words do not.
fn has_random_run(value: &str) -> bool {
    value
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|run| {
            run.len() >= 16
                && run.chars().any(|c| c.is_ascii_alphabetic())
                && run.chars().any(|c| c.is_ascii_digit())
        })
}

/// True for a value shaped like a secret: a known credential format, or token or base64
/// characters (`A-Za-z0-9_-+/=.`) holding a run of at least 16 letters and digits that has
/// both. Slugs, dates and paths such as `paper-cards-2026-11-12` break into short runs and
/// are not secret-shaped.
fn secret_shaped(value: &str) -> bool {
    known_secret_value(value)
        || (value
            .chars()
            .all(|c| token_char(c) || matches!(c, '+' | '/' | '=' | '.'))
            && has_random_run(value))
}

/// How an option's or variable's name bears on its value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Secrecy {
    /// The name says nothing about secrecy.
    No,
    /// The name names a secret: the value is redacted.
    Always,
    /// The name is a bare or lookup `KEY` option: the value is redacted only if it is
    /// secret-shaped.
    IfShaped,
}

/// How `name` (an option such as `--api-token`, or a `NAME` in `NAME=value`) bears on its
/// value.
fn option_secrecy(name: &str) -> Secrecy {
    let bare = name.trim_start_matches('-');
    if bare.is_empty() {
        return Secrecy::No;
    }
    if name.starts_with('-') {
        let upper = bare.to_ascii_uppercase();
        let words: Vec<&str> = upper.split(|c: char| !c.is_ascii_alphanumeric()).collect();
        if words.iter().any(|w| SECRET_OPTION_WORDS.contains(w)) {
            return Secrecy::Always;
        }
        // A `KEY` word, or a word ending in `KEY` (`--apikey`, `--hmackey`), names a secret
        // key unless the option is a bare `--key` or a lookup key such as `--sort-key`.
        let mut lookup_key = false;
        for (i, w) in words.iter().enumerate() {
            if *w == "KEY" {
                if words.len() == 1 || (i > 0 && LOOKUP_KEY_QUALIFIERS.contains(&words[i - 1])) {
                    lookup_key = true;
                } else {
                    return Secrecy::Always;
                }
            } else if w.len() > 3 && w.ends_with("KEY") {
                return Secrecy::Always;
            }
        }
        return if lookup_key {
            Secrecy::IfShaped
        } else {
            Secrecy::No
        };
    }
    let variable = bare.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        && !bare.starts_with(|c: char| c.is_ascii_digit());
    if variable && is_secret_name(bare) {
        Secrecy::Always
    } else {
        Secrecy::No
    }
}

/// Whether `value`, given to an option or variable of this secrecy, is redacted.
fn redacts(secrecy: Secrecy, value: &str) -> bool {
    match secrecy {
        Secrecy::No => known_secret_value(value),
        Secrecy::Always => true,
        Secrecy::IfShaped => secret_shaped(value),
    }
}

/// Redacts URL credentials, values in a known credential format, `--secret=value`,
/// `--secret value` and `SECRET=value` arguments, and secret-shaped values of bare `KEY`
/// options. Returns the redacted argv and the indices that changed.
pub fn redact_argv(argv: &[String]) -> (Vec<String>, Vec<usize>) {
    let mut out: Vec<String> = argv.to_vec();
    let mut changed = BTreeSet::new();
    for i in 0..out.len() {
        if has_url_credentials(&out[i]) {
            out[i] = redact_url_credentials(&out[i]);
            changed.insert(i);
        }
        if i == 0 {
            continue;
        }
        if known_secret_value(&argv[i]) {
            out[i] = REDACTED.to_owned();
            changed.insert(i);
            continue;
        }
        // Split the URL-redacted text, so rebuilding `name=REDACTED` keeps URL
        // credentials in `name` redacted.
        match out[i].split_once('=') {
            Some((name, value)) if !value.is_empty() && redacts(option_secrecy(name), value) => {
                out[i] = format!("{name}={REDACTED}");
                changed.insert(i);
            }
            Some(_) => {}
            None if argv[i].starts_with('-') => {
                let secrecy = option_secrecy(&argv[i]);
                if secrecy != Secrecy::No
                    && let Some(next) = argv.get(i + 1)
                    && !next.starts_with('-')
                    && redacts(secrecy, next)
                {
                    out[i + 1] = REDACTED.to_owned();
                    changed.insert(i + 1);
                }
            }
            None => {}
        }
    }
    (out, changed.into_iter().collect())
}

fn allowed(name: &str, allow: &[String]) -> bool {
    allow.iter().any(|p| match p.strip_suffix('*') {
        Some(prefix) => name.starts_with(prefix),
        None => name == p,
    })
}

/// Applies the allowlist, then drops anything that looks like a secret.
pub fn select_env(
    vars: impl IntoIterator<Item = (String, String)>,
    allow: &[String],
) -> (BTreeMap<String, String>, Vec<String>) {
    let mut kept = BTreeMap::new();
    let mut redacted = Vec::new();
    for (k, v) in vars {
        if !allowed(&k, allow) {
            continue;
        }
        if is_secret_name(&k) || has_url_credentials(&v) {
            redacted.push(k);
        } else {
            kept.insert(k, v);
        }
    }
    redacted.sort();
    (kept, redacted)
}

fn first_line(cmd: &mut Command) -> Option<String> {
    let out = cmd.stdin(Stdio::null()).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = if out.stdout.iter().any(|b| !b.is_ascii_whitespace()) {
        out.stdout
    } else {
        out.stderr
    };
    String::from_utf8_lossy(&text)
        .lines()
        .next()
        .map(|l| l.trim().to_owned())
}

fn git_output(cwd: &Path, args: &[&str]) -> Option<Vec<u8>> {
    let out = Command::new("git")
        .args(args)
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    out.status.success().then_some(out.stdout)
}

fn git_line(cwd: &Path, args: &[&str]) -> Option<String> {
    git_output(cwd, args).map(|o| String::from_utf8_lossy(&o).trim().to_owned())
}

/// Git state of the work tree containing `cwd`. Paths inside `exclude` (prov's state
/// directory) are left out of the dirty list.
pub fn git_state(cwd: &Path, exclude: &Path) -> Value {
    if Command::new("git")
        .arg("--version")
        .stdin(Stdio::null())
        .output()
        .is_err()
    {
        return json!({"status": "unavailable", "reason": "git is not installed or not on PATH"});
    }
    let Some(top) = git_line(cwd, &["rev-parse", "--show-toplevel"]) else {
        return json!({"status": "none", "reason": "not inside a git work tree"});
    };
    let top = PathBuf::from(top);
    let head = git_line(&top, &["rev-parse", "--verify", "-q", "HEAD"]);
    let branch = git_line(&top, &["symbolic-ref", "-q", "--short", "HEAD"]);
    let Some(status) = git_output(
        &top,
        &["status", "--porcelain=v1", "-z", "--untracked-files=all"],
    ) else {
        return json!({"status": "error", "toplevel": top, "head": head, "reason": "git status failed"});
    };
    let exclude_rel = exclude.canonicalize().ok().and_then(|e| {
        e.strip_prefix(top.canonicalize().ok()?)
            .ok()
            .map(Path::to_path_buf)
    });
    let mut fields = status.split(|b| *b == 0).filter(|f| !f.is_empty());
    let mut dirty: Vec<(String, String)> = Vec::new();
    while let Some(f) = fields.next() {
        let s = String::from_utf8_lossy(f);
        if s.len() < 4 {
            continue;
        }
        let (xy, path) = (s[..2].to_owned(), s[3..].to_owned());
        if xy.starts_with('R') || xy.starts_with('C') {
            fields.next(); // the original path
        }
        if exclude_rel
            .as_ref()
            .is_some_and(|e| !e.as_os_str().is_empty() && Path::new(&path).starts_with(e))
        {
            continue;
        }
        dirty.push((xy, path));
    }
    dirty.sort_by(|a, b| a.1.cmp(&b.1));
    let mut h = Sha256::new();
    for (xy, path) in &dirty {
        let p = top.join(path);
        let content = match fs::symlink_metadata(&p) {
            Ok(m) if m.is_symlink() => fs::read_link(&p)
                .map(|t| format!("symlink:{}", t.to_string_lossy()))
                .unwrap_or_else(|e| format!("unreadable:{e}")),
            Ok(m) if m.is_file() => hash_file(&p)
                .map(|(_, h)| h)
                .unwrap_or_else(|e| format!("unreadable:{e}")),
            Ok(_) => "dir".to_owned(),
            Err(_) => "absent".to_owned(),
        };
        h.update(format!("{xy} {path} {content}\n"));
    }
    json!({
        "status": "ok",
        "toplevel": top,
        "head": head,
        "branch": branch,
        "dirty": !dirty.is_empty(),
        "dirty_paths": dirty.iter().map(|(xy, p)| json!({"status": xy, "path": p})).collect::<Vec<_>>(),
        "dirty_sha256": hex(&h.finalize()),
        "state_dir_excluded": exclude_rel.is_some(),
    })
}

fn find_program(argv0: &str, cwd: &Path) -> Option<PathBuf> {
    if argv0.contains('/') {
        let p = cwd.join(argv0);
        return p.is_file().then_some(p);
    }
    std::env::split_paths(&std::env::var_os("PATH")?)
        .map(|d| d.join(argv0))
        .find(|p| is_executable(p))
}

#[cfg(unix)]
fn is_executable(p: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

#[cfg(not(unix))]
fn is_executable(p: &Path) -> bool {
    p.is_file()
}

fn program_info(argv0: &str, cwd: &Path) -> Option<ProgramInfo> {
    let path = find_program(argv0, cwd)?;
    let path = path.canonicalize().unwrap_or(path);
    let (bytes, sha256) = hash_file(&path).ok()?;
    Some(ProgramInfo {
        path: path.to_string_lossy().into_owned(),
        bytes,
        sha256,
    })
}

fn sanitize_name(name: &str) -> String {
    let s: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let s = s.trim_matches('.').to_owned();
    if s.is_empty() { "run".to_owned() } else { s }
}

/// How long `prov run` keeps draining stdout and stderr after the command exits when
/// another process (such as a backgrounded grandchild) still holds a pipe open.
pub const STREAM_DRAIN_LIMIT: Duration = Duration::from_secs(1);

struct DrainGate {
    deadline: OnceLock<Instant>,
    limit: Duration,
    #[cfg(unix)]
    wake_r: std::io::PipeReader,
}

struct DrainTrigger {
    gate: Arc<DrainGate>,
    #[cfg(unix)]
    wake_w: Option<std::io::PipeWriter>,
}

impl DrainTrigger {
    fn new(limit: Duration) -> io::Result<(Self, Arc<DrainGate>)> {
        #[cfg(unix)]
        let (wake_r, wake_w) = std::io::pipe()?;
        let gate = Arc::new(DrainGate {
            deadline: OnceLock::new(),
            limit,
            #[cfg(unix)]
            wake_r,
        });
        let trigger = DrainTrigger {
            gate: Arc::clone(&gate),
            #[cfg(unix)]
            wake_w: Some(wake_w),
        };
        Ok((trigger, gate))
    }

    fn arm(&mut self) {
        let _ = self.gate.deadline.set(Instant::now() + self.gate.limit);
        #[cfg(unix)]
        {
            self.wake_w.take();
        }
    }
}

impl Drop for DrainTrigger {
    fn drop(&mut self) {
        let _ = self.gate.deadline.set(Instant::now());
        #[cfg(unix)]
        {
            self.wake_w.take();
        }
    }
}

struct Tee {
    bytes: u64,
    sha256: String,
    echo_failed: bool,
    write_error: Option<String>,
    still_open: bool,
}

#[cfg(unix)]
fn duration_to_poll_ms(d: Duration) -> libc::c_int {
    d.as_nanos()
        .div_ceil(1_000_000)
        .min(libc::c_int::MAX as u128) as libc::c_int
}

/// Waits for `fd` to become readable or closed until `deadline`, retrying on `EINTR` without
/// extending the deadline. Returns `Ok(Some(revents))` when ready, or `Ok(None)` on timeout.
#[cfg(unix)]
fn poll_until(fd: libc::c_int, deadline: Instant) -> io::Result<Option<libc::c_short>> {
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let timeout_ms = duration_to_poll_ms(remaining);
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: `pfd` is a valid pointer to one `pollfd` struct.
        let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if rc == 0 {
            return Ok(None);
        }
        return Ok(Some(pfd.revents));
    }
}

#[cfg(unix)]
fn tee<R: Read + std::os::unix::io::AsRawFd>(
    mut src: R,
    mut echo: Option<Box<dyn Write + Send>>,
    file: Option<File>,
    gate: Arc<DrainGate>,
) -> io::Result<Tee> {
    use std::os::unix::io::AsRawFd;

    let mut file = file.map(BufWriter::new);
    let mut buf = vec![0u8; 64 * 1024];
    let mut h = Sha256::new();
    let mut total = 0u64;
    let mut echo_failed = false;
    let mut write_error = None;
    let mut still_open = false;

    let src_fd = src.as_raw_fd();
    let wake_fd = gate.wake_r.as_raw_fd();
    let mut checked_after_exit = false;

    loop {
        let revents = if let Some(&deadline) = gate.deadline.get() {
            if Instant::now() >= deadline && checked_after_exit {
                // If all writers already closed (POLLHUP) right as the deadline elapsed,
                // drain the finite buffered tail to EOF; otherwise stop draining.
                match poll_until(src_fd, deadline)? {
                    Some(re) if (re & libc::POLLHUP) != 0 => re,
                    _ => {
                        still_open = true;
                        break;
                    }
                }
            } else {
                checked_after_exit = true;
                match poll_until(src_fd, deadline)? {
                    Some(re) => re,
                    None => {
                        still_open = true;
                        break;
                    }
                }
            }
        } else {
            let mut pfds = [
                libc::pollfd {
                    fd: src_fd,
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: wake_fd,
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];
            // SAFETY: `pfds` is a valid 2-element array of `pollfd`.
            let rc = unsafe { libc::poll(pfds.as_mut_ptr(), 2, -1) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            if pfds[0].revents == 0 {
                continue;
            }
            pfds[0].revents
        };

        if (revents & libc::POLLNVAL) != 0 {
            return Err(io::Error::from_raw_os_error(libc::EBADF));
        }

        let n = match src.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        let chunk = &buf[..n];
        h.update(chunk);
        total += n as u64;
        if let Some(f) = &mut file
            && write_error.is_none()
            && let Err(e) = f.write_all(chunk)
        {
            write_error = Some(e.to_string());
        }
        if let Some(out) = &mut echo
            && (out.write_all(chunk).is_err() || out.flush().is_err())
        {
            echo = None;
            echo_failed = true;
        }
    }
    if let Some(mut f) = file
        && write_error.is_none()
        && let Err(e) = f.flush()
    {
        write_error = Some(e.to_string());
    }
    Ok(Tee {
        bytes: total,
        sha256: hex(&h.finalize()),
        echo_failed,
        write_error,
        still_open,
    })
}

#[cfg(not(unix))]
fn tee<R: Read + Send + 'static>(
    mut src: R,
    mut echo: Option<Box<dyn Write + Send>>,
    file: Option<File>,
    gate: Arc<DrainGate>,
) -> io::Result<Tee> {
    use std::sync::mpsc::{self, RecvTimeoutError, TryRecvError};

    let (tx, rx) = mpsc::sync_channel::<io::Result<Vec<u8>>>(16);
    std::thread::spawn(move || {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            match src.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if tx.send(Ok(buf[..n].to_vec())).is_err() {
                        break;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    let _ = tx.send(Err(e));
                    break;
                }
            }
        }
    });

    let mut file = file.map(BufWriter::new);
    let mut h = Sha256::new();
    let mut total = 0u64;
    let mut echo_failed = false;
    let mut write_error = None;
    let mut still_open = false;
    let mut checked_after_exit = false;

    loop {
        let chunk = match gate.deadline.get() {
            Some(&deadline) => {
                if Instant::now() >= deadline && checked_after_exit {
                    still_open = true;
                    break;
                }
                checked_after_exit = true;
                let rem = deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    match rx.try_recv() {
                        Ok(Ok(chunk)) => chunk,
                        Ok(Err(e)) => return Err(e),
                        Err(TryRecvError::Disconnected) => break,
                        Err(TryRecvError::Empty) => {
                            still_open = true;
                            break;
                        }
                    }
                } else {
                    match rx.recv_timeout(rem) {
                        Ok(Ok(chunk)) => chunk,
                        Ok(Err(e)) => return Err(e),
                        Err(RecvTimeoutError::Disconnected) => break,
                        Err(RecvTimeoutError::Timeout) => {
                            still_open = true;
                            break;
                        }
                    }
                }
            }
            None => match rx.recv_timeout(Duration::from_millis(50)) {
                Ok(Ok(chunk)) => chunk,
                Ok(Err(e)) => return Err(e),
                Err(RecvTimeoutError::Disconnected) => break,
                Err(RecvTimeoutError::Timeout) => continue,
            },
        };
        h.update(&chunk);
        total += chunk.len() as u64;
        if let Some(f) = &mut file
            && write_error.is_none()
            && let Err(e) = f.write_all(&chunk)
        {
            write_error = Some(e.to_string());
        }
        if let Some(out) = &mut echo
            && (out.write_all(&chunk).is_err() || out.flush().is_err())
        {
            echo = None;
            echo_failed = true;
        }
    }
    if let Some(mut f) = file
        && write_error.is_none()
        && let Err(e) = f.flush()
    {
        write_error = Some(e.to_string());
    }
    Ok(Tee {
        bytes: total,
        sha256: hex(&h.finalize()),
        echo_failed,
        write_error,
        still_open,
    })
}

pub struct RunSpec {
    pub argv: Vec<String>,
    /// Absolute working directory for the command.
    pub cwd: PathBuf,
    pub inputs: Vec<String>,
    pub outputs: Vec<String>,
    pub name: Option<String>,
    /// Absolute state directory; records go to `<state_dir>/runs/`.
    pub state_dir: PathBuf,
    pub extra_env: Vec<String>,
    pub store_streams: bool,
    pub git: bool,
    pub python: bool,
    pub rerun_of: Option<String>,
    pub echo: Echo,
    /// Paths left out of directory snapshots besides the state directory.
    pub exclude: Vec<PathBuf>,
}

/// Where the command's output is passed through to while it is recorded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Echo {
    Off,
    /// stdout to stdout, stderr to stderr.
    Terminal,
    /// Both streams to stderr, keeping prov's stdout for its own report.
    Stderr,
}

/// The command started, but prov failed before its record was complete. `prov` exits 125
/// for this, so it cannot be mistaken for the command's own exit status.
#[derive(Debug)]
pub struct AfterStart {
    /// The record as far as it was assembled, when it got that far.
    pub record: Option<String>,
}

impl std::fmt::Display for AfterStart {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the command ran, but prov could not complete its run record")
    }
}

/// Contents of `<id>.json` while the command runs; replaced by the record when it finishes.
fn placeholder(id: &str) -> String {
    format!(
        "{}\n",
        json!({
            "schema": SCHEMA,
            "id": id,
            "status": "incomplete",
            "note": "prov reserved this record when the command started and has not completed it; the run was interrupted or prov failed",
        })
    )
}

/// The interrupt or quit signal that reached prov while a `CatchInterrupts` guard was alive, or
/// 0. A forked child gets its own copy, which its own handler may also set.
#[cfg(unix)]
static PENDING: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);

#[cfg(unix)]
extern "C" fn note_signal(sig: libc::c_int) {
    // A lock-free atomic store is async-signal-safe; the handler does nothing else.
    PENDING.store(sig, std::sync::atomic::Ordering::Relaxed);
}

/// While alive, prov catches the terminal's interrupt and quit signals (SIGINT, SIGQUIT) and
/// only notes them, so Ctrl-C stops the command (which shares the terminal's process group)
/// while prov still writes its record. A signal that prov started out ignoring, as under
/// `nohup`, stays ignored.
///
/// It must exist before the placeholder record: from then until the command starts, a signal
/// that killed prov would leave an incomplete record for a command that never ran. It ends
/// once the command and its streams are done, so a later signal still kills prov and leaves
/// the placeholder to mark the run as interrupted. A signal that reaches prov before the fork, or the forked child
/// before exec, keeps the command from starting (see `restore_in`); `run` then removes the
/// placeholder and dies by that signal. A Ctrl-C reaches both, as they share the terminal's
/// process group. A signal sent to prov alone after the fork counts as one during the run.
/// Caught signals reset to their default at exec, and `restore_in` gives the command back the
/// dispositions prov started with.
struct CatchInterrupts {
    #[cfg(unix)]
    previous: [(libc::c_int, libc::sigaction); 2],
}

impl CatchInterrupts {
    #[cfg(unix)]
    fn new() -> Self {
        use std::ptr;
        PENDING.store(0, std::sync::atomic::Ordering::Relaxed);
        let previous = [libc::SIGINT, libc::SIGQUIT].map(|sig| {
            // SAFETY: `sigaction` is plain data, for which all zeroes is a valid value. The
            // calls cannot fail: the signal numbers are valid and catchable, and the pointers
            // are valid or null.
            unsafe {
                let mut old: libc::sigaction = std::mem::zeroed();
                libc::sigaction(sig, ptr::null(), &mut old);
                // Read first and install only if not ignored, so an ignored signal is never
                // caught, not even briefly.
                if old.sa_sigaction != libc::SIG_IGN {
                    let mut catch: libc::sigaction = std::mem::zeroed();
                    catch.sa_sigaction = note_signal as *const () as libc::sighandler_t;
                    // Restart interrupted system calls, so the handler disturbs no I/O.
                    catch.sa_flags = libc::SA_RESTART;
                    libc::sigemptyset(&mut catch.sa_mask);
                    libc::sigaction(sig, &catch, ptr::null_mut());
                }
                (sig, old)
            }
        });
        CatchInterrupts { previous }
    }

    #[cfg(not(unix))]
    fn new() -> Self {
        CatchInterrupts {}
    }

    /// The signal noted since this guard was created, if any.
    fn pending(&self) -> Option<i32> {
        #[cfg(unix)]
        {
            let sig = PENDING.load(std::sync::atomic::Ordering::Relaxed);
            (sig != 0).then_some(sig)
        }
        #[cfg(not(unix))]
        None
    }

    /// Makes `command` start with the dispositions that prov had before this guard, and keeps
    /// it from starting when a signal was noted before it could exec.
    fn restore_in(&self, command: &mut Command) {
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            let previous = self.previous;
            // SAFETY: the closure runs in the forked child before exec and calls only
            // `sigaction` and an atomic load, which are async-signal-safe; it allocates
            // nothing (an OS error holds only its code) and takes no lock.
            unsafe {
                command.pre_exec(move || {
                    restore(&previous);
                    // The child's copy of PENDING holds a signal that reached prov before the
                    // fork, or this child before the line above; either stops the command. A
                    // later signal meets the restored disposition.
                    if PENDING.load(std::sync::atomic::Ordering::Relaxed) != 0 {
                        return Err(io::Error::from_raw_os_error(libc::EINTR));
                    }
                    Ok(())
                });
            }
        }
        #[cfg(not(unix))]
        let _ = command;
    }
}

#[cfg(unix)]
fn restore(previous: &[(libc::c_int, libc::sigaction); 2]) {
    for (sig, old) in previous {
        // SAFETY: reinstalls a disposition that `sigaction` returned in `CatchInterrupts::new`.
        unsafe { libc::sigaction(*sig, old, std::ptr::null_mut()) };
    }
}

impl Drop for CatchInterrupts {
    fn drop(&mut self) {
        #[cfg(unix)]
        restore(&self.previous);
    }
}

static PARTIAL_SEQ: AtomicU64 = AtomicU64::new(0);

/// Stages a run placeholder into a `.partial` file and atomically links it into
/// `<id>.json` without overwriting any existing record. Retries with `-2`, `-3`,
/// ... on `AlreadyExists`. On failure returns the error and any `.partial`
/// filename left behind for `abandon` to remove.
fn stage_placeholder(
    runs: &Path,
    stamp: &str,
    name: &str,
) -> std::result::Result<(String, PathBuf), (anyhow::Error, Option<String>)> {
    let mut id = format!("{stamp}-{name}");
    let mut n = 1;
    loop {
        let p = runs.join(format!("{id}.json"));
        let seq = PARTIAL_SEQ.fetch_add(1, Ordering::Relaxed);
        let partial_name = format!("{id}.{}.{seq}.partial", std::process::id());
        let partial = runs.join(&partial_name);
        let mut f = match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&partial)
        {
            Ok(f) => f,
            Err(e) => {
                let e =
                    anyhow::Error::new(e).context(format!("cannot create {}", partial.display()));
                return Err((e, None));
            }
        };
        // Test hook, absent from release builds: wait here, with `.partial`
        // created but not yet written or linked into `<id>.json`, so a SIGKILL
        // leaves no 0-byte `<id>.json` and signal/write-failure tests can act.
        #[cfg(debug_assertions)]
        if let Some(go) = std::env::var_os("PROV_TEST_PAUSE_UNTIL") {
            while !Path::new(&go).exists() {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        }
        if let Err(e) = f.write_all(placeholder(&id).as_bytes()) {
            drop(f);
            let e = anyhow::Error::new(e).context(format!("cannot write {}", partial.display()));
            return Err((e, Some(partial_name)));
        }
        drop(f);
        match fs::hard_link(&partial, &p) {
            Ok(()) => {
                let _ = fs::remove_file(&partial);
                return Ok((id, p));
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                let _ = fs::remove_file(&partial);
                n += 1;
                id = format!("{stamp}-{name}-{n}");
            }
            Err(e) => {
                let e = anyhow::Error::new(e).context(format!("cannot create {}", p.display()));
                return Err((e, Some(partial_name)));
            }
        }
    }
}

/// Ends a run that failed before its command started: removes the `files` it made in `runs`, so
/// nothing is left behind, then dies by the signal that `interrupts` noted, if any, as prov
/// would have without the guard. Returns the error to report otherwise, naming each file it
/// could not remove; a file that does not exist was never made.
fn abandon(
    mut e: anyhow::Error,
    runs: &Path,
    files: impl IntoIterator<Item = String>,
    interrupts: CatchInterrupts,
) -> anyhow::Error {
    for f in files {
        let path = runs.join(f);
        if let Err(r) = fs::remove_file(&path)
            && r.kind() != io::ErrorKind::NotFound
        {
            e = e.context(format!(
                "cannot remove {}, left behind: {r}",
                path.display()
            ));
        }
    }
    let Some(sig) = interrupts.pending() else {
        return e;
    };
    drop(interrupts);
    #[cfg(unix)]
    // SAFETY: `raise` touches no Rust state.
    unsafe {
        libc::raise(sig)
    };
    e.context(format!(
        "interrupted by signal {sig} before the command started"
    ))
}

pub struct RunOutcome {
    pub record: RunRecord,
    pub path: PathBuf,
}

impl RunOutcome {
    /// Exit status for `prov run`: the command's own failure first, then prov's findings.
    pub fn exit_code(&self) -> u8 {
        let e = &self.record.exit;
        if !e.success {
            return match (e.code, e.signal) {
                (Some(c), _) => u8::try_from(c & 0xff).ok().filter(|c| *c != 0).unwrap_or(1),
                (None, Some(s)) => u8::try_from(128 + s).unwrap_or(1),
                _ => 1,
            };
        }
        u8::from(
            self.record
                .findings
                .iter()
                .any(|f| f.severity == Severity::Error),
        )
    }
}

pub fn execute(spec: &RunSpec) -> Result<RunOutcome> {
    let Some(argv0) = spec.argv.first() else {
        bail!("no command given; put it after `--`");
    };
    let resolve = |p: &str| spec.cwd.join(p);
    let mut skip = vec![spec.state_dir.clone()];
    skip.extend(spec.exclude.iter().cloned());
    // A directory input leaves out declared outputs inside it: the run is meant to write them.
    let mut input_skip = skip.clone();
    input_skip.extend(spec.outputs.iter().map(|p| resolve(p)));
    let take_with = |p: &str, skip: &[PathBuf]| {
        let abs = resolve(p);
        snapshot(&abs, &exclusions(&abs, skip))
    };
    let take = |p: &str| take_with(p, &skip);
    let take_input = |p: &str| take_with(p, &input_skip);
    let mut inputs = Vec::new();
    for p in &spec.inputs {
        let snap = take_input(p);
        match &snap {
            Snapshot::Missing => bail!("input {p} not found (relative to {})", spec.cwd.display()),
            Snapshot::Unreadable { error } => bail!("input {p} cannot be read: {error}"),
            _ => {}
        }
        inputs.push(InputEntry {
            path: p.clone(),
            state: snap,
            modified_by_run: false,
            after: None,
        });
    }
    let outputs_before: Vec<Snapshot> = spec.outputs.iter().map(|p| take(p)).collect();

    let mut allow: Vec<String> = DEFAULT_ENV.iter().map(|s| (*s).to_owned()).collect();
    allow.extend(spec.extra_env.iter().cloned());
    let vars = std::env::vars_os()
        .filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?)));
    let (env, env_redacted) = select_env(vars, &allow);
    let git = if spec.git {
        git_state(&spec.cwd, &spec.state_dir)
    } else {
        json!({"status": "skipped", "reason": "--no-git"})
    };
    let mut tools = BTreeMap::new();
    tools.insert(
        "uv".to_owned(),
        first_line(Command::new("uv").arg("--version")),
    );
    tools.insert(
        "git".to_owned(),
        first_line(Command::new("git").arg("--version")),
    );
    if spec.python {
        tools.insert(
            "python".to_owned(),
            first_line(
                Command::new("uv")
                    .args(["run", "--no-project", "python", "--version"])
                    .current_dir(&spec.cwd),
            ),
        );
    }
    let program = program_info(argv0, &spec.cwd);

    let runs = spec.state_dir.join("runs");
    fs::create_dir_all(&runs).with_context(|| format!("cannot create {}", runs.display()))?;
    let name = sanitize_name(spec.name.as_deref().unwrap_or_else(|| {
        Path::new(argv0)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("run")
    }));
    let started = jiff::Timestamp::now();
    let stamp = format!(
        "{}.{:03}Z",
        started.strftime("%Y%m%dT%H%M%S"),
        started.subsec_millisecond()
    );
    // Catch interrupts before the placeholder exists, so that none can leave it incomplete.
    let interrupts = CatchInterrupts::new();
    let (id, record_path) = match stage_placeholder(&runs, &stamp, &name) {
        Ok(res) => res,
        Err((e, leftover)) => return Err(abandon(e, &runs, leftover, interrupts)),
    };
    let streams = |ext: &str| spec.store_streams.then(|| format!("{id}.{ext}"));
    let (out_rel, err_rel) = (streams("stdout"), streams("stderr"));
    struct Started {
        child: std::process::Child,
        out_file: Option<File>,
        err_file: Option<File>,
        drain_trigger: DrainTrigger,
        drain_gate: Arc<DrainGate>,
    }
    // Until the command starts, a failure leaves nothing behind.
    let start = || -> Result<Started> {
        let open = |rel: &Option<String>| -> Result<Option<File>> {
            rel.as_ref()
                .map(|r| {
                    File::create(runs.join(r))
                        .with_context(|| format!("cannot create {}", runs.join(r).display()))
                })
                .transpose()
        };
        let (out_file, err_file) = (open(&out_rel)?, open(&err_rel)?);
        let (drain_trigger, drain_gate) =
            DrainTrigger::new(STREAM_DRAIN_LIMIT).context("cannot create stream drain pipe")?;
        let mut command = Command::new(argv0);
        command
            .args(&spec.argv[1..])
            .current_dir(&spec.cwd)
            .stdin(Stdio::inherit())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        interrupts.restore_in(&mut command);
        let child = command
            .spawn()
            .with_context(|| format!("cannot start {argv0}"))?;
        Ok(Started {
            child,
            out_file,
            err_file,
            drain_trigger,
            drain_gate,
        })
    };
    let clock = Instant::now();
    let Started {
        mut child,
        out_file,
        err_file,
        mut drain_trigger,
        drain_gate,
    } = match start() {
        Ok(started) => started,
        Err(e) => {
            let files = [Some(format!("{id}.json")), out_rel, err_rel];
            return Err(abandon(e, &runs, files.into_iter().flatten(), interrupts));
        }
    };
    let after_start = |e: anyhow::Error| e.context(AfterStart { record: None });
    let stdout = child.stdout.take().expect("stdout is piped");
    let stderr = child.stderr.take().expect("stderr is piped");
    let sink = |to_stdout: bool| -> Option<Box<dyn Write + Send>> {
        match (spec.echo, to_stdout) {
            (Echo::Off, _) => None,
            (Echo::Terminal, true) => Some(Box::new(io::stdout())),
            _ => Some(Box::new(io::stderr())),
        }
    };
    let (out_sink, err_sink) = (sink(true), sink(false));
    let out_gate = Arc::clone(&drain_gate);
    let err_gate = drain_gate;
    let t_out = std::thread::spawn(move || tee(stdout, out_sink, out_file, out_gate));
    let t_err = std::thread::spawn(move || tee(stderr, err_sink, err_file, err_gate));
    let status = child
        .wait()
        .context("waiting for the command")
        .map_err(after_start)?;
    drain_trigger.arm();
    let out_tee = t_out
        .join()
        .expect("stdout thread panicked")
        .context("reading stdout")
        .map_err(after_start)?;
    let err_tee = t_err
        .join()
        .expect("stderr thread panicked")
        .context("reading stderr")
        .map_err(after_start)?;
    drop(interrupts);
    let duration_ms = clock.elapsed().as_millis() as u64;
    let ended = jiff::Timestamp::now();

    #[cfg(unix)]
    let signal = std::os::unix::process::ExitStatusExt::signal(&status);
    #[cfg(not(unix))]
    let signal: Option<i32> = None;

    let mut findings = Vec::new();
    if !status.success() {
        findings.push(Finding::new(
            "command-failed",
            Severity::Warn,
            &id,
            match (status.code(), signal) {
                (Some(c), _) => format!("command exited with status {c}"),
                (None, Some(s)) => format!("command was killed by signal {s}"),
                _ => "command failed".to_owned(),
            },
        ));
    }
    let open_streams: Vec<&str> = [("stdout", &out_tee), ("stderr", &err_tee)]
        .into_iter()
        .filter(|(_, t)| t.still_open)
        .map(|(label, _)| label)
        .collect();
    if !open_streams.is_empty() {
        let joined = open_streams.join(" and ");
        let pronoun = if open_streams.len() == 1 {
            "it"
        } else {
            "them"
        };
        let limit_ms = STREAM_DRAIN_LIMIT.as_millis() as u64;
        findings.push(
            Finding::new(
                "streams-open",
                Severity::Warn,
                &id,
                format!(
                    "{joined} stayed open for {} s after the command exited; stopped draining (a background process may still hold {pronoun})",
                    STREAM_DRAIN_LIMIT.as_secs()
                ),
            )
            .with_data(json!({
                "streams": open_streams,
                "limit_ms": limit_ms,
            })),
        );
    }
    for (label, t) in [("stdout", &out_tee), ("stderr", &err_tee)] {
        if t.echo_failed {
            findings.push(Finding::new(
                "echo-failed",
                Severity::Warn,
                &id,
                format!(
                    "could not pass {label} through to the terminal; it was still hashed and stored"
                ),
            ));
        }
        if let Some(e) = &t.write_error {
            findings.push(Finding::new(
                "stream-not-stored",
                Severity::Error,
                &id,
                format!("could not store {label}: {e}; its hash and size are still recorded"),
            ));
        }
    }
    for input in &mut inputs {
        let now = take_input(&input.path);
        if now != input.state {
            findings.push(
                Finding::new(
                    "input-modified",
                    Severity::Error,
                    &input.path,
                    format!(
                        "input changed during the run: {} before, {} after",
                        input.state.describe(),
                        now.describe()
                    ),
                )
                .with_data(json!({"run": id})),
            );
            input.modified_by_run = true;
            input.after = Some(now);
        }
    }
    let mut outputs = Vec::new();
    for (p, before) in spec.outputs.iter().zip(outputs_before) {
        let state = take(p);
        match &state {
            Snapshot::Missing => findings.push(Finding::new(
                "output-missing",
                Severity::Error,
                p,
                "declared output does not exist after the run",
            )),
            Snapshot::Unreadable { error } => findings.push(Finding::new(
                "output-unreadable",
                Severity::Error,
                p,
                format!("declared output cannot be read: {error}"),
            )),
            _ if state == before => findings.push(Finding::new(
                "output-unchanged",
                Severity::Warn,
                p,
                "output has the same content as before the run; the run may not have written it",
            )),
            _ => {}
        }
        outputs.push(OutputEntry {
            path: p.clone(),
            before,
            state,
        });
    }

    let (argv, argv_redacted) = redact_argv(&spec.argv);
    if !argv_redacted.is_empty() {
        findings.push(
            Finding::new(
                "argv-redacted",
                Severity::Warn,
                &id,
                format!(
                    "{} command-line arguments looked like secrets and were recorded as {REDACTED}; the record cannot be rerun",
                    argv_redacted.len()
                ),
            )
            .with_data(json!({"indices": argv_redacted})),
        );
    }
    let record = RunRecord {
        schema: SCHEMA.to_owned(),
        id: id.clone(),
        status: RecordStatus::Complete,
        name,
        tool: "prov".to_owned(),
        tool_version: crate::VERSION.to_owned(),
        argv,
        argv_redacted,
        cwd: spec.cwd.to_string_lossy().into_owned(),
        started_at: started.to_string(),
        ended_at: ended.to_string(),
        duration_ms,
        exit: ExitInfo {
            success: status.success(),
            code: status.code(),
            signal,
        },
        env,
        env_redacted,
        env_allowlist: allow,
        git,
        tools,
        program,
        inputs,
        outputs,
        stdout: StreamInfo {
            bytes: out_tee.bytes,
            sha256: out_tee.sha256,
            path: out_rel,
        },
        stderr: StreamInfo {
            bytes: err_tee.bytes,
            sha256: err_tee.sha256,
            path: err_rel,
        },
        findings,
        rerun_of: spec.rerun_of.clone(),
    };
    write_final_record(&record_path, &record)?;
    Ok(RunOutcome {
        record,
        path: record_path,
    })
}

/// Stages the completed `rf.run/1` record through `manifest::write_atomic` (unique
/// `<record_path>.<pid>.<seq>.partial` file, cleaned up on error) and wraps any failure in
/// [`AfterStart`] with the serialized record so callers can still emit it on stderr.
fn write_final_record(record_path: &Path, record: &RunRecord) -> Result<()> {
    let mut data = serde_json::to_vec_pretty(record)
        .map_err(|e| anyhow::Error::new(e).context(AfterStart { record: None }))?;
    data.push(b'\n');
    crate::manifest::write_atomic(record_path, |w| {
        w.write_all(&data)
            .with_context(|| format!("cannot write {}", record_path.display()))
    })
    .map_err(|e| {
        e.context(AfterStart {
            record: Some(String::from_utf8_lossy(&data).into_owned()),
        })
    })
}

pub fn read_record(path: &Path) -> Result<RunRecord> {
    let label = path.display();
    let data = fs::read(path).with_context(|| format!("cannot read {label}"))?;
    let v: Value =
        serde_json::from_slice(&data).with_context(|| format!("{label}: invalid JSON"))?;
    check_schema(&v, "rf.run", 1, &label.to_string())?;
    if v.get("status").and_then(Value::as_str) == Some("incomplete") {
        bail!(
            "{label}: incomplete record; the run was interrupted or prov failed before writing it"
        );
    }
    let rec: RunRecord =
        serde_json::from_value(v).with_context(|| format!("{label}: invalid rf.run/1 record"))?;
    let mut hashes: Vec<(&str, &str)> = vec![
        ("stdout", rec.stdout.sha256.as_str()),
        ("stderr", rec.stderr.sha256.as_str()),
    ];
    hashes.extend(rec.program.iter().map(|p| ("program", p.sha256.as_str())));
    for i in &rec.inputs {
        let after = i.after.iter().flat_map(Snapshot::sha256s);
        hashes.extend(
            i.state
                .sha256s()
                .into_iter()
                .chain(after)
                .map(|h| (i.path.as_str(), h)),
        );
    }
    for o in &rec.outputs {
        let both = o.before.sha256s().into_iter().chain(o.state.sha256s());
        hashes.extend(both.map(|h| (o.path.as_str(), h)));
    }
    if let Some((what, h)) = hashes.into_iter().find(|(_, h)| !is_sha256(h)) {
        bail!(
            "{label}: invalid rf.run/1 record: {what} has sha256 {h:?}, not 64 lowercase hex digits"
        );
    }
    Ok(rec)
}

fn tree_changes(a: &[TreeEntry], b: &[TreeEntry]) -> Value {
    let am: BTreeMap<&str, &TreeEntry> = a.iter().map(|e| (e.path(), e)).collect();
    let bm: BTreeMap<&str, &TreeEntry> = b.iter().map(|e| (e.path(), e)).collect();
    let removed: Vec<&str> = am
        .keys()
        .filter(|k| !bm.contains_key(*k))
        .copied()
        .collect();
    let added: Vec<&str> = bm
        .keys()
        .filter(|k| !am.contains_key(*k))
        .copied()
        .collect();
    let changed: Vec<&str> = am
        .iter()
        .filter(|(k, v)| bm.get(*k).is_some_and(|w| w != *v))
        .map(|(k, _)| *k)
        .collect();
    json!({"added": added, "removed": removed, "changed": changed})
}

fn drift(rule: &str, subject: &str, expected: &Snapshot, now: &Snapshot) -> Finding {
    let mut data = json!({"expected": expected.sha256(), "actual": now.sha256()});
    if let (Snapshot::Dir { files: a, .. }, Snapshot::Dir { files: b, .. }) = (expected, now) {
        data["files"] = tree_changes(a, b);
    }
    Finding::new(
        rule,
        Severity::Error,
        subject,
        format!("recorded {}, now {}", expected.describe(), now.describe()),
    )
    .with_data(data)
}

/// Re-hashes a record's inputs, outputs, stored streams and program.
pub fn verify_record(path: &Path, root: Option<&Path>) -> Result<Report> {
    let rec = read_record(path)?;
    let base = root
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from(&rec.cwd));
    let dir = path.parent().unwrap_or(Path::new("."));
    let mut report = Report::default();
    let (mut ok, mut bad, mut skipped) = (0u64, 0u64, 0u64);
    for i in &rec.inputs {
        let expected = i.after.as_ref().unwrap_or(&i.state);
        let now = snapshot(&base.join(&i.path), expected.excluded());
        if &now == expected {
            ok += 1;
        } else {
            bad += 1;
            let rule = if now == Snapshot::Missing {
                "input-missing"
            } else {
                "input-drift"
            };
            report.push(drift(rule, &i.path, expected, &now));
        }
    }
    for o in &rec.outputs {
        if matches!(o.state, Snapshot::Missing | Snapshot::Unreadable { .. }) {
            skipped += 1;
            report.push(Finding::new(
                "output-unchecked",
                Severity::Warn,
                &o.path,
                format!(
                    "the run left no readable output ({}); nothing to verify",
                    o.state.describe()
                ),
            ));
            continue;
        }
        let now = snapshot(&base.join(&o.path), o.state.excluded());
        if now == o.state {
            ok += 1;
        } else {
            bad += 1;
            let rule = if now == Snapshot::Missing {
                "output-missing"
            } else {
                "output-drift"
            };
            report.push(drift(rule, &o.path, &o.state, &now));
        }
    }
    for (label, s) in [("stdout", &rec.stdout), ("stderr", &rec.stderr)] {
        let Some(p) = &s.path else {
            skipped += 1;
            report.push(Finding::new(
                "stream-unchecked",
                Severity::Info,
                &rec.id,
                format!("{label} was not stored; only its recorded hash is known"),
            ));
            continue;
        };
        match hash_file(&dir.join(p)) {
            Ok((n, h)) if h == s.sha256 && n == s.bytes => ok += 1,
            Ok((n, h)) => {
                bad += 1;
                report.push(Finding::new("stream-drift", Severity::Error, p, format!("stored {label} differs from the record: {n} bytes, sha256 {} (recorded {} bytes, {})", short(&h), s.bytes, short(&s.sha256))));
            }
            Err(e) => {
                bad += 1;
                report.push(Finding::new(
                    "stream-missing",
                    Severity::Error,
                    p,
                    format!("stored {label} cannot be read: {e}"),
                ));
            }
        }
    }
    if let Some(prog) = &rec.program {
        match hash_file(Path::new(&prog.path)) {
            Ok((_, h)) if h == prog.sha256 => ok += 1,
            Ok(_) => report.push(Finding::new(
                "program-changed",
                Severity::Warn,
                &prog.path,
                "the executable differs from the one recorded",
            )),
            Err(e) => report.push(Finding::new(
                "program-changed",
                Severity::Warn,
                &prog.path,
                format!("the recorded executable cannot be read: {e}"),
            )),
        }
    }
    report.push(
        Finding::new(
            "run-verify-summary",
            Severity::Info,
            &rec.id,
            format!("{ok} ok, {bad} drifted or missing, {skipped} unchecked (inputs, outputs, streams and program, against {})", base.display()),
        )
        .with_data(json!({"ok": ok, "drifted": bad, "unchecked": skipped, "root": base})),
    );
    Ok(report)
}

/// Whether a declared path stays inside the run directory.
fn contained(p: &str) -> bool {
    let path = Path::new(p);
    if path.is_absolute() {
        return false;
    }
    let mut depth = 0i32;
    for c in path.components() {
        match c {
            Component::Normal(_) => depth += 1,
            Component::ParentDir => {
                depth -= 1;
                if depth < 0 {
                    return false;
                }
            }
            Component::CurDir => {}
            _ => return false,
        }
    }
    true
}

/// Copies a file or directory tree, recreating symlinks rather than following them. Paths in
/// `skip` (canonical) are not copied, so a destination inside the source cannot recurse.
fn copy_tree(from: &Path, to: &Path, skip: &[PathBuf]) -> Result<()> {
    let meta = fs::metadata(from).with_context(|| format!("cannot read {}", from.display()))?;
    if let Some(parent) = to.parent() {
        fs::create_dir_all(parent)?;
    }
    if meta.is_file() {
        fs::copy(from, to)
            .with_context(|| format!("cannot copy {} to {}", from.display(), to.display()))?;
        return Ok(());
    }
    let from = from.canonicalize()?;
    let walker = walkdir::WalkDir::new(&from)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| !skip.iter().any(|s| e.path() == s));
    for e in walker {
        let e = e?;
        let rel = e.path().strip_prefix(&from)?;
        let dest = to.join(rel);
        let ft = e.file_type();
        if ft.is_dir() {
            fs::create_dir_all(&dest)?;
        } else if ft.is_symlink() {
            let target = fs::read_link(e.path())?;
            #[cfg(unix)]
            std::os::unix::fs::symlink(&target, &dest)?;
            #[cfg(not(unix))]
            bail!(
                "cannot recreate symlink {} on this platform",
                e.path().display()
            );
        } else if ft.is_file() {
            fs::copy(e.path(), &dest)
                .with_context(|| format!("cannot copy {}", e.path().display()))?;
        }
    }
    Ok(())
}

/// Removes a file, symlink or directory tree; a missing path is not an error.
fn remove_path(p: &Path) -> Result<()> {
    let removed = match fs::symlink_metadata(p) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => Err(e),
        Ok(m) if m.is_dir() => fs::remove_dir_all(p),
        Ok(_) => fs::remove_file(p),
    };
    removed.with_context(|| format!("cannot remove {}", p.display()))
}

pub struct RerunOptions {
    pub record: PathBuf,
    pub in_place: bool,
    pub scratch: Option<PathBuf>,
    pub compare: bool,
    pub tol: Tolerance,
    pub state_dir: PathBuf,
    pub echo: Echo,
    pub store_streams: bool,
    pub git: bool,
}

/// Reruns a recorded command and compares its outputs and streams with the recorded ones.
///
/// Outputs are cleared first (moved to `<work>/baseline/` in place; deleted from the scratch
/// copy), so an output the rerun does not write is reported rather than compared stale.
pub fn rerun(opts: &RerunOptions) -> Result<(Report, RunOutcome)> {
    let rec = read_record(&opts.record)?;
    if !rec.argv_redacted.is_empty() {
        bail!(
            "{}: arguments {:?} were recorded as {REDACTED} because they looked like secrets; the command cannot be rerun from the record",
            opts.record.display(),
            rec.argv_redacted
        );
    }
    let base = PathBuf::from(&rec.cwd);
    let mut report = Report::default();
    let now = jiff::Timestamp::now();
    let stamp = format!(
        "{}.{:03}Z",
        now.strftime("%Y%m%dT%H%M%S"),
        now.subsec_millisecond()
    );
    let work = opts.scratch.clone().unwrap_or_else(|| {
        opts.state_dir
            .join("reruns")
            .join(format!("{}-{stamp}", sanitize_name(&rec.id)))
    });
    if work.exists() && fs::read_dir(&work)?.next().is_some() {
        bail!("{} exists and is not empty", work.display());
    }
    fs::create_dir_all(&work).with_context(|| format!("cannot create {}", work.display()))?;
    let work = work.canonicalize()?;
    let outputs_abs: Vec<PathBuf> = rec
        .outputs
        .iter()
        .map(|o| canonical_or_lexical(&base.join(&o.path)))
        .collect();
    // Never copied, cleared or snapshotted: prov's state, the rerun's own directory, and what
    // the recorded snapshots left out other than declared outputs (an earlier state dir).
    let mut protect = vec![canonical_or_lexical(&opts.state_dir), work.clone()];
    // Not copied into the scratch directory or snapshotted: the above and declared outputs.
    let mut skip = protect.clone();
    for (path, snap) in rec
        .inputs
        .iter()
        .map(|i| (&i.path, &i.state))
        .chain(rec.outputs.iter().map(|o| (&o.path, &o.state)))
    {
        for x in snap.excluded() {
            let abs = canonical_or_lexical(&base.join(path).join(x));
            if !outputs_abs.contains(&abs) {
                protect.push(abs.clone());
            }
            skip.push(abs);
        }
    }
    let inputs_abs: Vec<PathBuf> = rec
        .inputs
        .iter()
        .map(|i| lexical(&base.join(&i.path)))
        .collect();
    // Clearing an output that is, or contains, a declared input would destroy the input.
    let holds_input = |o: &str| {
        let o = lexical(&base.join(o));
        inputs_abs.iter().any(|i| i.starts_with(&o))
    };
    let holds_protected = |p: &Path| {
        let p = canonical_or_lexical(p);
        protect.iter().any(|s| s.starts_with(&p))
    };
    let not_cleared = |path: &str, why: &str| {
        Finding::new(
            "output-not-cleared",
            Severity::Warn,
            path,
            format!(
                "{why}, so it was not cleared before the rerun; if the rerun does not rewrite it, it is reported as not rewritten"
            ),
        )
    };

    let (cwd, baselines): (PathBuf, Vec<PathBuf>) = if opts.in_place {
        let dir = work.join("baseline");
        let mut paths = Vec::new();
        for (i, o) in rec.outputs.iter().enumerate() {
            let src = base.join(&o.path);
            let name = Path::new(&o.path)
                .file_name()
                .map(|n| n.to_owned())
                .unwrap_or_else(|| "output".into());
            let dest = dir.join(i.to_string()).join(name);
            if fs::symlink_metadata(&src).is_ok() {
                copy_tree(&src, &dest, &protect)?;
                if holds_input(&o.path) {
                    report.push(not_cleared(
                        &o.path,
                        "output is or contains a declared input",
                    ));
                } else if holds_protected(&src) {
                    report.push(not_cleared(
                        &o.path,
                        "output contains prov's state directory",
                    ));
                } else {
                    remove_path(&src)?;
                }
            }
            paths.push(dest);
        }
        (base.clone(), paths)
    } else {
        if let Some(o) = rec.outputs.iter().find(|o| !contained(&o.path)) {
            bail!(
                "output {} lies outside the run directory, so a scratch rerun would write the original; use --in-place",
                o.path
            );
        }
        for i in &rec.inputs {
            if contained(&i.path) {
                copy_tree(&base.join(&i.path), &work.join(&i.path), &skip)?;
            } else {
                report.push(Finding::new(
                    "input-not-isolated",
                    Severity::Warn,
                    &i.path,
                    "input lies outside the run directory; the rerun reads the original",
                ));
            }
        }
        for o in &rec.outputs {
            let at = work.join(&o.path);
            // An output inside a copied input directory came along with it; clear it.
            if fs::symlink_metadata(&at).is_ok() {
                if holds_input(&o.path) {
                    report.push(not_cleared(
                        &o.path,
                        "output is or contains a declared input",
                    ));
                } else {
                    remove_path(&at)?;
                }
            }
            if let Some(parent) = at.parent() {
                fs::create_dir_all(parent)?;
            }
        }
        (
            work.clone(),
            rec.outputs.iter().map(|o| base.join(&o.path)).collect(),
        )
    };
    let base_str = base.to_string_lossy();
    for a in rec.argv.iter().skip(1) {
        if !opts.in_place && Path::new(a).is_absolute() && a.starts_with(base_str.as_ref()) {
            report.push(Finding::new("argv-absolute-path", Severity::Warn, a, "argument is an absolute path into the original run directory; the rerun may read or write the original"));
        }
    }
    for i in &rec.inputs {
        let at = if contained(&i.path) {
            cwd.join(&i.path)
        } else {
            base.join(&i.path)
        };
        let now = snapshot(&at, i.state.excluded());
        if now != i.state {
            let mut f = drift("input-drift", &i.path, &i.state, &now);
            f.message = format!(
                "rerun input differs from what the recorded run read ({}); the rerun is not a faithful reproduction",
                f.message
            );
            report.push(f);
            if i.modified_by_run {
                report.push(Finding::new(
                    "input-modified-by-original-run",
                    Severity::Warn,
                    &i.path,
                    "the recorded run changed this input, so its pre-run content is not available",
                ));
            }
        }
    }
    let spec = RunSpec {
        argv: rec.argv.clone(),
        cwd: cwd.clone(),
        inputs: rec.inputs.iter().map(|i| i.path.clone()).collect(),
        outputs: rec.outputs.iter().map(|o| o.path.clone()).collect(),
        name: Some(format!("{}-rerun", rec.name)),
        state_dir: opts.state_dir.clone(),
        extra_env: rec
            .env_allowlist
            .iter()
            .filter(|p| !DEFAULT_ENV.contains(&p.as_str()))
            .cloned()
            .collect(),
        store_streams: opts.store_streams,
        git: opts.git,
        python: rec.tools.contains_key("python"),
        rerun_of: Some(rec.id.clone()),
        echo: opts.echo,
        exclude: skip.clone(),
    };
    let outcome = execute(&spec)?;
    // What the rerun's own record found (an input it modified, a stream it could not store).
    report.extend(outcome.record.findings.iter().cloned());
    let (was, is) = (&rec.exit, &outcome.record.exit);
    if was.success != is.success || was.code != is.code || was.signal != is.signal {
        let show = |e: &ExitInfo| match (e.code, e.signal) {
            (Some(c), _) => format!("status {c}"),
            (None, Some(s)) => format!("signal {s}"),
            _ => "unknown".to_owned(),
        };
        report.push(
            Finding::new(
                "exit-status-differs",
                Severity::Error,
                &outcome.record.id,
                format!("recorded exit {}, rerun exit {}", show(was), show(is)),
            )
            .with_data(json!({"recorded": was, "rerun": is})),
        );
    }
    let (mut same, mut close, mut differ) = (0u64, 0u64, 0u64);
    for ((o, new), baseline) in rec
        .outputs
        .iter()
        .zip(&outcome.record.outputs)
        .zip(&baselines)
    {
        if new.state == new.before && !matches!(new.before, Snapshot::Missing) {
            differ += 1;
            report.push(Finding::new(
                "output-not-rewritten",
                Severity::Error,
                &o.path,
                format!(
                    "the rerun left this output as it was before it started ({}), so it cannot be compared",
                    new.state.describe()
                ),
            ));
            continue;
        }
        let fs = compare_output(
            &o.path,
            &o.state,
            &new.state,
            baseline,
            &cwd.join(&new.path),
            opts.compare,
            opts.tol,
        );
        for f in &fs {
            match f.rule.as_str() {
                "output-identical" => same += 1,
                "output-equal-within-tolerance" => close += 1,
                _ if f.severity == Severity::Error => differ += 1,
                _ => {}
            }
        }
        report.extend(fs);
    }
    let (mut streams_same, mut streams_differ) = (0u64, 0u64);
    for (label, was, is, severity) in [
        (
            "stdout",
            &rec.stdout,
            &outcome.record.stdout,
            Severity::Error,
        ),
        (
            "stderr",
            &rec.stderr,
            &outcome.record.stderr,
            Severity::Warn,
        ),
    ] {
        if was.sha256 == is.sha256 {
            streams_same += 1;
            report.push(Finding::new(
                "stream-identical",
                Severity::Info,
                label,
                format!("{label} is byte-identical ({} bytes)", is.bytes),
            ));
        } else {
            streams_differ += 1;
            report.push(
                Finding::new(
                    &format!("{label}-differs"),
                    severity,
                    label,
                    format!(
                        "{label} differs: recorded {} bytes, sha256 {}; rerun {} bytes, sha256 {}",
                        was.bytes,
                        short(&was.sha256),
                        is.bytes,
                        short(&is.sha256)
                    ),
                )
                .with_data(json!({"recorded": was, "rerun": is})),
            );
        }
    }
    report.push(
        Finding::new(
            "rerun-summary",
            Severity::Info,
            &outcome.record.id,
            format!(
                "rerun of {} in {}: {same} outputs identical, {close} equal within tolerance (rtol {}, atol {}), {differ} differ or not rewritten; streams: {streams_same} identical, {streams_differ} differ; record {}",
                rec.id,
                cwd.display(),
                opts.tol.rtol,
                opts.tol.atol,
                outcome.path.display()
            ),
        )
        .with_data(json!({"rerun_of": rec.id, "cwd": cwd, "record": outcome.path, "identical": same, "within_tolerance": close, "differ": differ, "streams_identical": streams_same, "streams_differ": streams_differ, "rtol": opts.tol.rtol, "atol": opts.tol.atol})),
    );
    Ok((report, outcome))
}

#[allow(clippy::too_many_arguments)]
fn compare_output(
    path: &str,
    recorded: &Snapshot,
    new: &Snapshot,
    baseline: &Path,
    produced: &Path,
    structural: bool,
    tol: Tolerance,
) -> Vec<Finding> {
    match (recorded, new) {
        (Snapshot::Missing, Snapshot::Missing) => vec![Finding::new(
            "output-not-produced",
            Severity::Info,
            path,
            "neither the recorded run nor the rerun produced this output",
        )],
        (Snapshot::Missing | Snapshot::Unreadable { .. }, _) => vec![Finding::new(
            "output-new",
            Severity::Warn,
            path,
            format!(
                "the recorded run left {}, the rerun produced {}",
                recorded.describe(),
                new.describe()
            ),
        )],
        (_, Snapshot::Missing) => vec![Finding::new(
            "output-missing",
            Severity::Error,
            path,
            "the rerun did not produce this output",
        )],
        (_, Snapshot::Unreadable { error }) => vec![Finding::new(
            "output-unreadable",
            Severity::Error,
            path,
            format!("rerun output cannot be read: {error}"),
        )],
        (Snapshot::File { sha256: a, .. }, Snapshot::File { sha256: b, .. }) => {
            vec![compare_file(
                path, a, b, baseline, produced, structural, tol,
            )]
        }
        (Snapshot::Dir { files: a, .. }, Snapshot::Dir { files: b, .. }) => {
            let am: BTreeMap<&str, &TreeEntry> = a.iter().map(|e| (e.path(), e)).collect();
            let bm: BTreeMap<&str, &TreeEntry> = b.iter().map(|e| (e.path(), e)).collect();
            let keys: BTreeSet<&str> = am.keys().chain(bm.keys()).copied().collect();
            let mut out = Vec::new();
            for k in keys {
                let subject = format!("{path}/{k}");
                match (am.get(k), bm.get(k)) {
                    (Some(_), None) => out.push(Finding::new(
                        "output-missing",
                        Severity::Error,
                        &subject,
                        "the rerun did not produce this file",
                    )),
                    (None, Some(_)) => out.push(Finding::new(
                        "output-new",
                        Severity::Warn,
                        &subject,
                        "the rerun produced a file the recorded run did not",
                    )),
                    (
                        Some(TreeEntry::File { sha256: x, .. }),
                        Some(TreeEntry::File { sha256: y, .. }),
                    ) => {
                        out.push(compare_file(
                            &subject,
                            x,
                            y,
                            &baseline.join(k),
                            &produced.join(k),
                            structural,
                            tol,
                        ));
                    }
                    (Some(x), Some(y)) if x == y => out.push(Finding::new(
                        "output-identical",
                        Severity::Info,
                        &subject,
                        "identical symlink",
                    )),
                    _ => out.push(Finding::new(
                        "output-kind-changed",
                        Severity::Error,
                        &subject,
                        "entry type or symlink target differs",
                    )),
                }
            }
            out
        }
        _ => vec![Finding::new(
            "output-kind-changed",
            Severity::Error,
            path,
            format!(
                "recorded {}, rerun produced {}",
                recorded.describe(),
                new.describe()
            ),
        )],
    }
}

#[allow(clippy::too_many_arguments)]
fn compare_file(
    subject: &str,
    recorded: &str,
    new: &str,
    baseline: &Path,
    produced: &Path,
    structural: bool,
    tol: Tolerance,
) -> Finding {
    if recorded == new {
        return Finding::new(
            "output-identical",
            Severity::Info,
            subject,
            format!("byte-identical (sha256 {})", short(new)),
        );
    }
    let bytes_differ = || {
        Finding::new(
            "output-bytes-differ",
            Severity::Error,
            subject,
            format!(
                "bytes differ: recorded sha256 {}, rerun {}",
                short(recorded),
                short(new)
            ),
        )
    };
    let Some(kind) = Kind::for_path(Path::new(subject)).filter(|_| structural) else {
        return bytes_differ();
    };
    let (a, b) = match (fs::read(baseline), fs::read(produced)) {
        (Ok(a), Ok(b)) => (a, b),
        (Err(e), _) | (_, Err(e)) => {
            let mut f = bytes_differ();
            f.message.push_str(&format!("; values not compared: {e}"));
            return f;
        }
    };
    // Values are compared only against a baseline that still matches the record.
    if sha256_bytes(&a) != recorded {
        let mut f = bytes_differ();
        f.message.push_str(&format!(
            "; the recorded {} output no longer exists unchanged, so values were not compared",
            kind.name()
        ));
        return f;
    }
    match compare::compare(kind, &a, &b, tol) {
        Ok(d) if d.total == 0 => Finding::new(
            "output-equal-within-tolerance",
            Severity::Info,
            subject,
            format!(
                "bytes differ but every {} value matches within rtol {}, atol {}",
                kind.name(),
                tol.rtol,
                tol.atol
            ),
        ),
        Ok(d) => {
            let first = d
                .kept
                .first()
                .map(|x| format!("; first at {}: {} vs {}", x.location, x.baseline, x.rerun))
                .unwrap_or_default();
            Finding::new(
                "output-values-differ",
                Severity::Error,
                subject,
                format!(
                    "{} {} values differ beyond rtol {}, atol {}{first}",
                    d.total,
                    kind.name(),
                    tol.rtol,
                    tol.atol
                ),
            )
            .with_data(json!({"total": d.total, "differences": d.kept}))
        }
        Err(e) => {
            let mut f = bytes_differ();
            f.message.push_str(&format!("; values not compared: {e}"));
            f
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_filter() {
        let vars = [
            ("PATH", "/bin"),
            ("UV_INDEX_URL", "https://user:pw@example.invalid/simple"),
            ("UV_CACHE_DIR", "/cache"),
            ("UV_PUBLISH_TOKEN", "t"),
            ("OPENAI_API_KEY", "k"),
            ("MY_SETTING", "x"),
            ("GH_AUTH", "x"),
        ]
        .map(|(k, v)| (k.to_owned(), v.to_owned()));
        let allow: Vec<String> = ["PATH", "UV_*", "OPENAI_API_KEY", "GH_*"]
            .map(String::from)
            .to_vec();
        let (kept, redacted) = select_env(vars, &allow);
        assert_eq!(kept.keys().collect::<Vec<_>>(), ["PATH", "UV_CACHE_DIR"]);
        assert_eq!(
            redacted,
            [
                "GH_AUTH",
                "OPENAI_API_KEY",
                "UV_INDEX_URL",
                "UV_PUBLISH_TOKEN"
            ]
        );
    }

    #[test]
    fn secret_names_include_pass_pwd_and_pat() {
        for n in [
            "DB_PASS",
            "GPG_PASSPHRASE",
            "MYSQL_PWD",
            "GITHUB_PAT",
            "SSH_PRIVATE_FILE",
        ] {
            assert!(is_secret_name(n), "{n}");
        }
        for n in ["PATH", "PYTHONPATH", "LANG", "PATTERN", "SPATIAL_DIM"] {
            assert!(!is_secret_name(n), "{n}");
        }
        let all: Vec<String> = vec!["*".into()];
        let vars = [("MYSQL_PWD", "x"), ("GITHUB_PAT", "x"), ("PATH", "/bin")]
            .map(|(k, v)| (k.to_owned(), v.to_owned()));
        let (kept, redacted) = select_env(vars, &all);
        assert_eq!(kept.keys().collect::<Vec<_>>(), ["PATH"]);
        assert_eq!(redacted, ["GITHUB_PAT", "MYSQL_PWD"]);
    }

    #[test]
    fn argv_redaction() {
        let argv: Vec<String> = [
            "curl",
            "https://u:p@h.invalid/a?b=https://x@y",
            "--auth-token",
            "t",
            "--author",
            "me",
            "--passes=3",
            "--db-password=pw",
            "GITHUB_PAT=g",
            "--api-key",
            "--verbose",
            "ok",
        ]
        .map(String::from)
        .to_vec();
        let (out, idx) = redact_argv(&argv);
        assert_eq!(out[1], "https://REDACTED@h.invalid/a?b=https://REDACTED@y");
        assert_eq!(out[3], REDACTED);
        assert_eq!(out[5], "me");
        assert_eq!(out[6], "--passes=3");
        assert_eq!(out[7], "--db-password=REDACTED");
        assert_eq!(out[8], "GITHUB_PAT=REDACTED");
        // A secret option followed by another option takes no value.
        assert_eq!(out[10], "--verbose");
        assert_eq!(idx, [1, 3, 7, 8]);
    }

    #[test]
    fn key_options_redact_only_secrets() {
        // Split synthetic tokens/headers so secret scanners do not flag test fixtures.
        let secret = concat!("sk-", "ant-api03-AbCdEf0123456789xyz");
        let argv: Vec<String> = [
            "papers",
            "card",
            "--key",
            "60",
            "--sort-key=title",
            "--api-key",
            "short",
            "--access-key=abc",
            "--privatekey",
            "p",
            "--hmac-key",
            "correct horse",
            "--stripe-key=P@ss!",
            "--sort-key",
            "title",
            "--key",
            "Zx9Qw8Er7Ty6Ui5Op4As3Df2",
            "--key=c2VjcmV0LXZhbHVlLTAxMjM0NTY3",
            "--name",
            secret,
            concat!("-----BEGIN ", "OPENSSH PRIVATE KEY-----"),
            "deadbeef",
        ]
        .map(String::from)
        .to_vec();
        let (out, idx) = redact_argv(&argv);
        assert_eq!(out[3], "60", "a plain value after --key is a lookup key");
        assert_eq!(out[4], "--sort-key=title");
        assert_eq!(out[6], REDACTED);
        assert_eq!(out[7], "--access-key=REDACTED");
        assert_eq!(out[9], REDACTED);
        assert_eq!(out[11], REDACTED, "any other KEY option is a secret key");
        assert_eq!(out[12], "--stripe-key=REDACTED");
        assert_eq!(out[14], "title");
        assert_eq!(out[16], REDACTED, "a secret-shaped value after --key");
        assert_eq!(out[17], "--key=REDACTED");
        assert_eq!(out[19], REDACTED, "a known token format anywhere");
        assert_eq!(out[20], REDACTED);
        assert_eq!(out[21], "deadbeef");
        assert_eq!(idx, [6, 7, 9, 11, 12, 16, 17, 19, 20]);
    }

    #[test]
    fn url_credentials_survive_a_redacted_query_value() {
        let argv: Vec<String> = [
            "git",
            // Split so secret scanners do not flag this fake token.
            concat!(
                "https://user:pass@git.invalid/r?private_token=glpat",
                "-0123456789abcdefABCD"
            ),
            concat!("sk-", "resnet-baseline-large"),
            "hf_datasets_cache_dir_v2",
        ]
        .map(String::from)
        .to_vec();
        let (out, idx) = redact_argv(&argv);
        assert_eq!(
            out[1],
            "https://REDACTED@git.invalid/r?private_token=REDACTED"
        );
        assert_eq!(
            out[2],
            concat!("sk-", "resnet-baseline-large"),
            "a prefix alone is not a secret"
        );
        assert_eq!(out[3], "hf_datasets_cache_dir_v2");
        assert_eq!(idx, [1]);
    }

    #[test]
    fn secret_shapes() {
        for v in [
            // Split synthetic tokens so secret scanners do not flag test fixtures.
            concat!("ghp_", "0123456789abcdefABCDEF"),
            concat!("AKIA", "IOSFODNN7EXAMPLE"),
            "hf_abcdefghij0123456789",
            "Zx9Qw8Er7Ty6Ui5Op4As3Df2",
            "3f2a9c0d4e5b6a7c8d9e0f1a2b3c4d5e",
        ] {
            assert!(secret_shaped(v), "{v}");
        }
        for v in [
            "60",
            "title",
            "paper-cards-2026-11-12",
            "data/cards/2026.json",
            "sk-short",
            "abcdefghijklmnopqrstuvwxyz",
            "results/run-2026-11-12T05-14-07.json",
        ] {
            assert!(!secret_shaped(v), "{v}");
        }
    }

    #[test]
    fn containment() {
        assert!(contained("a/b"));
        assert!(contained("a/../b"));
        assert!(!contained("../b"));
        assert!(!contained("a/../../b"));
        assert!(!contained("/etc/passwd"));
    }

    #[test]
    fn url_credentials() {
        assert!(has_url_credentials("https://u:p@host/x"));
        assert!(!has_url_credentials("https://host/x?a=b@c"));
        assert!(!has_url_credentials("/usr/bin"));
    }

    #[test]
    fn tee_stops_at_drain_limit_when_writer_stays_open() {
        let (rx, mut tx) = std::io::pipe().unwrap();
        let (mut trigger, gate) = DrainTrigger::new(Duration::from_millis(80)).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("out");
        let file = File::create(&path).unwrap();
        let echoed = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
        struct SharedBuf(Arc<std::sync::Mutex<Vec<u8>>>);
        impl Write for SharedBuf {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let sink: Box<dyn Write + Send> = Box::new(SharedBuf(Arc::clone(&echoed)));
        let handle = std::thread::spawn(move || tee(rx, Some(sink), Some(file), gate));
        tx.write_all(b"before-exit\n").unwrap();
        tx.flush().unwrap();
        let start = Instant::now();
        trigger.arm();
        let res = handle.join().unwrap().unwrap();
        let elapsed = start.elapsed();
        assert!(res.still_open);
        assert!(elapsed < Duration::from_secs(2), "elapsed {elapsed:?}");
        assert_eq!(res.bytes, b"before-exit\n".len() as u64);
        assert_eq!(res.sha256, sha256_bytes(b"before-exit\n"));
        assert_eq!(fs::read(&path).unwrap(), b"before-exit\n");
        assert_eq!(*echoed.lock().unwrap(), b"before-exit\n");
        drop(tx);
    }

    #[test]
    fn tee_closes_cleanly_when_writer_exits_before_limit() {
        let (rx, mut tx) = std::io::pipe().unwrap();
        let (mut trigger, gate) = DrainTrigger::new(Duration::from_millis(500)).unwrap();
        let handle = std::thread::spawn(move || tee(rx, None, None, gate));
        tx.write_all(b"hello\n").unwrap();
        trigger.arm();
        std::thread::sleep(Duration::from_millis(30));
        tx.write_all(b"late\n").unwrap();
        drop(tx);
        let res = handle.join().unwrap().unwrap();
        assert!(!res.still_open);
        assert_eq!(res.bytes, b"hello\nlate\n".len() as u64);
        assert_eq!(res.sha256, sha256_bytes(b"hello\nlate\n"));
    }

    #[test]
    fn tee_stops_at_drain_limit_under_continuous_writes() {
        let (rx, mut tx) = std::io::pipe().unwrap();
        let (mut trigger, gate) = DrainTrigger::new(Duration::from_millis(80)).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("out");
        let file = File::create(&path).unwrap();
        let handle = std::thread::spawn(move || tee(rx, None, Some(file), gate));
        let spammer = std::thread::spawn(move || {
            let chunk = [b'x'; 4096];
            while tx.write_all(&chunk).is_ok() {}
        });
        let start = Instant::now();
        trigger.arm();
        let res = handle.join().unwrap().unwrap();
        let elapsed = start.elapsed();
        assert!(res.still_open);
        assert!(elapsed < Duration::from_secs(2), "elapsed {elapsed:?}");
        let stored = fs::read(&path).unwrap();
        assert_eq!(stored.len() as u64, res.bytes);
        assert_eq!(sha256_bytes(&stored), res.sha256);
        // Once tee dropped its reader, the writer gets EPIPE and exits.
        spammer.join().unwrap();
    }

    #[test]
    fn stage_placeholder_preserves_existing_record_and_increments_id() {
        let dir = tempfile::tempdir().unwrap();
        let runs = dir.path();
        let stamp = "20261230T000000.000Z";
        let existing = runs.join(format!("{stamp}-job.json"));
        fs::write(&existing, b"existing-record\n").unwrap();

        let (id, path) = stage_placeholder(runs, stamp, "job").unwrap();
        assert_eq!(id, format!("{stamp}-job-2"));
        assert_eq!(path, runs.join(format!("{stamp}-job-2.json")));
        assert_eq!(fs::read(&existing).unwrap(), b"existing-record\n");

        let v: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(v["id"], id);
        assert_eq!(v["status"], "incomplete");

        let partials: Vec<_> = fs::read_dir(runs)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().ends_with(".partial"))
            .collect();
        assert!(partials.is_empty(), "leftover partials: {partials:?}");
    }

    #[test]
    fn stage_placeholder_concurrent_same_stamp_gets_distinct_ids() {
        let dir = tempfile::tempdir().unwrap();
        let runs = Arc::new(dir.path().to_path_buf());
        let stamp = "20261230T000000.000Z";
        let workers = 8;
        let barrier = Arc::new(std::sync::Barrier::new(workers));

        let handles: Vec<_> = (0..workers)
            .map(|_| {
                let runs = Arc::clone(&runs);
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    stage_placeholder(&runs, stamp, "job").unwrap()
                })
            })
            .collect();

        let mut ids = BTreeSet::new();
        for h in handles {
            let (id, path) = h.join().unwrap();
            assert_eq!(
                path.file_name().unwrap().to_str().unwrap(),
                format!("{id}.json")
            );
            let v: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            assert_eq!(v["id"], id);
            assert_eq!(v["status"], "incomplete");
            assert!(ids.insert(id), "duplicate run id assigned");
        }
        assert_eq!(ids.len(), workers);

        let partials: Vec<_> = fs::read_dir(runs.as_path())
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().ends_with(".partial"))
            .collect();
        assert!(partials.is_empty(), "leftover partials: {partials:?}");
    }

    fn sample_run_record(id: &str) -> RunRecord {
        let empty_sha = sha256_bytes(b"");
        RunRecord {
            schema: SCHEMA.to_owned(),
            id: id.to_owned(),
            status: RecordStatus::Complete,
            name: "job".to_owned(),
            tool: "prov".to_owned(),
            tool_version: crate::VERSION.to_owned(),
            argv: vec!["true".to_owned()],
            argv_redacted: Vec::new(),
            cwd: "/tmp/work".to_owned(),
            started_at: "2026-12-30T00:00:00Z".to_owned(),
            ended_at: "2026-12-30T00:00:01Z".to_owned(),
            duration_ms: 1000,
            exit: ExitInfo {
                success: true,
                code: Some(0),
                signal: None,
            },
            env: BTreeMap::new(),
            env_redacted: Vec::new(),
            env_allowlist: Vec::new(),
            git: json!({"status": "skipped", "reason": "--no-git"}),
            tools: BTreeMap::new(),
            program: None,
            inputs: Vec::new(),
            outputs: Vec::new(),
            stdout: StreamInfo {
                bytes: 0,
                sha256: empty_sha.clone(),
                path: None,
            },
            stderr: StreamInfo {
                bytes: 0,
                sha256: empty_sha,
                path: None,
            },
            findings: Vec::new(),
            rerun_of: None,
        }
    }

    fn partial_names_in(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|name| name.ends_with(".partial"))
            .collect();
        names.sort();
        names
    }

    #[test]
    fn write_final_record_uses_write_atomic_and_preserves_legacy_partial() {
        let dir = tempfile::tempdir().unwrap();
        let runs = dir.path();
        let id = "20261230T000000.000Z-job";
        let record_path = runs.join(format!("{id}.json"));
        let legacy_partial = runs.join(format!("{id}.json.partial"));
        fs::write(&record_path, placeholder(id)).unwrap();
        fs::write(&legacy_partial, b"pre-existing-partial\n").unwrap();

        let record = sample_run_record(id);
        write_final_record(&record_path, &record).unwrap();

        let loaded = read_record(&record_path).unwrap();
        assert_eq!(loaded.id, id);
        assert_eq!(loaded.status, RecordStatus::Complete);
        assert_eq!(
            fs::read(&legacy_partial).unwrap(),
            b"pre-existing-partial\n"
        );
        assert_eq!(partial_names_in(runs), vec![format!("{id}.json.partial")]);
    }

    #[test]
    fn write_final_record_preserves_after_start_and_legacy_partial_on_error() {
        let dir = tempfile::tempdir().unwrap();
        let runs = dir.path();
        let id = "20261230T000000.000Z-job";
        let record = sample_run_record(id);
        let expected_json = format!("{}\n", serde_json::to_string_pretty(&record).unwrap());

        // Rename failure: destination is a non-empty directory.
        let record_path = runs.join(format!("{id}.json"));
        fs::create_dir(&record_path).unwrap();
        fs::write(record_path.join("keep.txt"), b"stay").unwrap();
        let legacy_partial = runs.join(format!("{id}.json.partial"));
        fs::write(&legacy_partial, b"pre-existing-partial\n").unwrap();

        let err = write_final_record(&record_path, &record).unwrap_err();
        let after = err
            .downcast_ref::<AfterStart>()
            .expect("rename failure should carry AfterStart context");
        assert_eq!(after.record.as_deref(), Some(expected_json.as_str()));
        assert_eq!(
            fs::read(&legacy_partial).unwrap(),
            b"pre-existing-partial\n",
            "pre-existing {id}.json.partial must neither be clobbered nor deleted"
        );
        assert_eq!(
            partial_names_in(runs),
            vec![format!("{id}.json.partial")],
            "staging .partial file must be removed after rename failure"
        );

        // Staging create/write failure: parent directory does not exist.
        let missing_path = runs.join("missing-runs").join(format!("{id}.json"));
        let err = write_final_record(&missing_path, &record).unwrap_err();
        let after = err
            .downcast_ref::<AfterStart>()
            .expect("staging failure should carry AfterStart context");
        assert_eq!(after.record.as_deref(), Some(expected_json.as_str()));
    }
}
