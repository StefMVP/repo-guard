use crate::types::{GuardError, Profile, Result};
use fancy_regex::Regex;
use serde::Serialize;
use serde::de::DeserializeOwned;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::OnceLock;

pub const BETTERLEAKS_VERSION: &str = "1.9.0";

pub fn home_dir() -> PathBuf {
    env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/"))
}

pub fn repo_guard_root() -> PathBuf {
    if let Ok(root) = env::var("REPO_GUARD_ROOT")
        && !root.is_empty()
    {
        return PathBuf::from(root);
    }
    if let Ok(exe) = env::current_exe() {
        let canonical = exe.canonicalize().unwrap_or(exe);
        for ancestor in canonical.ancestors() {
            if ancestor.join("skills/public-repo").is_dir()
                || ancestor.join("assets/github-markdown-css").is_dir()
                || ancestor.join("examples/policy.toml").is_file()
            {
                return ancestor.to_path_buf();
            }
        }
    }
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

pub fn cli_path() -> PathBuf {
    if let Ok(cli) = env::var("REPO_GUARD_CLI")
        && !cli.is_empty()
    {
        return PathBuf::from(cli);
    }
    let root = repo_guard_root();
    let wrapper = root.join("bin/repo-guard");
    if wrapper.is_file() {
        return wrapper;
    }
    env::current_exe().unwrap_or(wrapper)
}

pub fn examples_dir() -> PathBuf {
    repo_guard_root().join("examples")
}

pub fn skill_dir() -> PathBuf {
    repo_guard_root().join("skills/public-repo")
}

pub fn shim_path() -> PathBuf {
    repo_guard_root().join("shims/gh")
}

pub fn config_dir() -> PathBuf {
    if let Ok(cfg) = env::var("REPO_GUARD_CONFIG")
        && !cfg.is_empty()
    {
        return PathBuf::from(cfg);
    }
    let xdg = env::var("XDG_CONFIG_HOME")
        .ok()
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| home_dir().join(".config"));
    xdg.join("repo-guard")
}

pub fn run(
    args: &[String],
    repo: Option<&Path>,
    data: Option<&[u8]>,
    allowed: &[i32],
    extra_env: Option<&BTreeMap<String, String>>,
) -> Result<Output> {
    if args.is_empty() {
        return Err(GuardError::new("Command arguments are empty."));
    }
    let mut cmd = Command::new(&args[0]);
    cmd.args(&args[1..]);
    if let Some(dir) = repo {
        cmd.current_dir(dir);
    }
    if let Some(env_map) = extra_env {
        cmd.envs(env_map);
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    if data.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut child = cmd.spawn().map_err(|_| {
        let name = Path::new(&args[0])
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(&args[0]);
        GuardError::new(format!(
            "{name} failed to start. No scan result was accepted."
        ))
    })?;
    let output = std::thread::scope(|s| -> std::io::Result<Output> {
        let writer = data.and_then(|input| {
            child.stdin.take().map(|mut stdin| {
                s.spawn(move || {
                    let _ = stdin.write_all(input);
                    drop(stdin);
                })
            })
        });
        let out = child.wait_with_output();
        if let Some(handle) = writer {
            let _ = handle.join();
        }
        out
    })?;
    let code = output.status.code().unwrap_or(-1);
    if !allowed.contains(&code) {
        let name = Path::new(&args[0])
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(&args[0]);
        return Err(GuardError::new(format!(
            "{name} failed (exit {code}). No scan result was accepted."
        )));
    }
    Ok(output)
}

pub fn git(repo: &Path, args: &[&str]) -> Result<Vec<u8>> {
    git_allowed(repo, args, &[0])
}

pub fn git_allowed(repo: &Path, args: &[&str], allowed: &[i32]) -> Result<Vec<u8>> {
    let mut full = Vec::with_capacity(args.len() + 1);
    full.push("git".to_string());
    full.extend(args.iter().map(|s| (*s).to_string()));
    Ok(run(&full, Some(repo), None, allowed, None)?.stdout)
}

pub fn repo_root(repo: &Path) -> Result<PathBuf> {
    let out = git(repo, &["rev-parse", "--show-toplevel"])?;
    let path_str = String::from_utf8_lossy(&out).trim().to_string();
    let path = PathBuf::from(path_str);
    Ok(path.canonicalize().unwrap_or(path))
}

fn state_base() -> PathBuf {
    env::var("REPO_GUARD_STATE")
        .ok()
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            let xdg = env::var("XDG_STATE_HOME")
                .ok()
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| home_dir().join(".local/state"));
            xdg.join("repo-guard")
        })
}

fn state_key(identity: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(identity.as_bytes());
    let digest = hex::encode(hasher.finalize());
    digest[..20].to_string()
}

/// Per-clone state (audits, reviews, reports), keyed by the Git common dir.
/// A checkout and its worktrees share it; other clones do not.
pub fn state_dir(repo: &Path) -> Result<PathBuf> {
    let out = git(
        repo,
        &["rev-parse", "--path-format=absolute", "--git-common-dir"],
    )?;
    let identity = String::from_utf8_lossy(&out).trim().to_string();
    Ok(state_base().join(state_key(&identity)))
}

pub fn ensure_state_dir(repo: &Path) -> Result<PathBuf> {
    let dir = state_dir(repo)?;
    fs::create_dir_all(&dir)?;
    let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
    Ok(dir)
}

/// Approval files. Each record approves exact content, so all clones of one
/// repository on this host can share them.
pub const APPROVAL_FILES: [&str; 3] = [
    "binary-reviews.json",
    "scanner-exceptions.json",
    "author-approvals.json",
];

/// Normalize a remote URL so that the forms that name one repository give one
/// value: `git@host:o/r.git`, `ssh://git@host/o/r` and `https://host/o/r.git`
/// all give `host/o/r`. Local paths give a canonical absolute path.
pub fn normalize_remote(url: &str, base: &Path) -> String {
    let url = url.trim();
    let local = |path: &str| -> String {
        let raw = Path::new(path);
        let joined = if raw.is_absolute() {
            raw.to_path_buf()
        } else {
            base.join(raw)
        };
        let canon = joined.canonicalize().unwrap_or(joined);
        let text = canon.to_string_lossy();
        let text = text.trim_end_matches('/');
        format!("file:{}", text.strip_suffix(".git").unwrap_or(text))
    };
    let network = |host: &str, path: &str| -> String {
        let host = host.rsplit('@').next().unwrap_or(host);
        let host = host.split(':').next().unwrap_or(host);
        let path = path.trim_matches('/');
        let path = path.strip_suffix(".git").unwrap_or(path);
        format!("{host}/{path}").to_lowercase()
    };
    if let Some((scheme, rest)) = url.split_once("://") {
        if scheme.eq_ignore_ascii_case("file") {
            return local(rest);
        }
        let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
        return network(host, path);
    }
    // scp-like syntax: a colon before any slash.
    if let Some(colon) = url.find(':')
        && colon > 0
        && !url[..colon].contains('/')
    {
        return network(&url[..colon], &url[colon + 1..]);
    }
    local(url)
}

fn remote_identity(repo: &Path) -> Result<Option<String>> {
    let out = git_allowed(repo, &["config", "--get", "remote.origin.url"], &[0, 1])?;
    let url = String::from_utf8_lossy(&out).trim().to_string();
    if url.is_empty() {
        return Ok(None);
    }
    let base = git(repo, &["rev-parse", "--path-format=absolute", "--git-dir"])?;
    let base = PathBuf::from(String::from_utf8_lossy(&base).trim());
    Ok(Some(normalize_remote(&url, &base)))
}

/// Approval state, keyed by the normalized `origin` URL, so that every clone,
/// worktree and land mirror of one repository on this host shares it.
/// A repository without `origin` uses its per-clone `state_dir`.
/// Approvals under the old per-clone key move here on first use.
pub fn approvals_dir(repo: &Path) -> Result<PathBuf> {
    let legacy = state_dir(repo)?;
    let Some(identity) = remote_identity(repo)? else {
        return Ok(legacy);
    };
    let dir = state_base().join(state_key(&format!("remote\0{identity}")));
    migrate_approvals(&legacy, &dir)?;
    Ok(dir)
}

pub fn ensure_approvals_dir(repo: &Path) -> Result<PathBuf> {
    let dir = approvals_dir(repo)?;
    fs::create_dir_all(&dir)?;
    let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
    Ok(dir)
}

/// Merge approval records from `from` into `to`. Records already in `to` win.
pub fn merge_approvals(from: &Path, to: &Path) -> Result<()> {
    if from == to {
        return Ok(());
    }
    for file in APPROVAL_FILES {
        let Some(old): Option<BTreeMap<String, serde_json::Value>> = load_json(&from.join(file))?
        else {
            continue;
        };
        let target = to.join(file);
        let current: BTreeMap<String, serde_json::Value> = load_json(&target)?.unwrap_or_default();
        let mut merged = old;
        merged.extend(current.clone());
        if merged != current {
            save_json(&target, &merged)?;
        }
    }
    Ok(())
}

/// One-time move of per-clone approvals into the shared key. The old file is
/// kept as `<name>.migrated`: nothing is lost and it is not merged again.
fn migrate_approvals(legacy: &Path, dir: &Path) -> Result<()> {
    if legacy == dir || !APPROVAL_FILES.iter().any(|f| legacy.join(f).is_file()) {
        return Ok(());
    }
    merge_approvals(legacy, dir)?;
    for file in APPROVAL_FILES {
        let src = legacy.join(file);
        if let Err(err) = fs::rename(&src, legacy.join(format!("{file}.migrated")))
            && err.kind() != std::io::ErrorKind::NotFound
        {
            return Err(err.into());
        }
    }
    Ok(())
}

pub fn which_bin(name: &str) -> Option<PathBuf> {
    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if candidate.is_file() && is_executable(&candidate) {
            return Some(candidate);
        }
    }
    None
}

pub fn cached_regex<'a>(
    slot: &'a OnceLock<std::result::Result<Regex, String>>,
    pattern: &str,
) -> Result<&'a Regex> {
    match slot.get_or_init(|| Regex::new(pattern).map_err(|err| err.to_string())) {
        Ok(re) => Ok(re),
        Err(err) => Err(GuardError::new(format!("Invalid regex pattern: {err}"))),
    }
}

pub fn save_json<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    }
    let tmp = path.with_extension("new");
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)?;
    let mut body = serde_json::to_string_pretty(value)?;
    body.push('\n');
    file.write_all(body.as_bytes())?;
    drop(file);
    fs::rename(&tmp, path)?;
    Ok(())
}

pub fn load_json<T: DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    if !path.exists() {
        return Ok(None);
    }
    let text = fs::read_to_string(path)?;
    Ok(Some(serde_json::from_str(&text)?))
}

pub fn policy_hash() -> Result<String> {
    let mut hasher = Sha256::new();
    let cfg = config_dir();
    if cfg.is_dir() {
        let mut tomls: Vec<PathBuf> = fs::read_dir(&cfg)?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("toml") && p.is_file())
            .collect();
        tomls.sort();
        for item in tomls {
            if let Some(name) = item.file_name().and_then(|s| s.to_str()) {
                hasher.update(name.as_bytes());
                hasher.update([0]);
                hasher.update(fs::read(&item)?);
            }
        }
    }
    if let Ok(exe) = env::current_exe()
        && let Ok(bytes) = fs::read(&exe)
    {
        hasher.update(bytes);
    }
    let root = repo_guard_root();
    let skill = skill_dir();
    if skill.is_dir() {
        let mut md_files = Vec::new();
        collect_md_files(&skill, &mut md_files);
        md_files.sort();
        for item in md_files {
            if let Ok(rel) = item.strip_prefix(&root) {
                hasher.update(rel.to_string_lossy().as_bytes());
                hasher.update([0]);
                hasher.update(fs::read(&item)?);
            }
        }
    }
    hasher.update(BETTERLEAKS_VERSION.as_bytes());
    Ok(hex::encode(hasher.finalize()))
}

fn collect_md_files(dir: &Path, out: &mut Vec<PathBuf>) {
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                collect_md_files(&path, out);
            } else if path.extension().and_then(|s| s.to_str()) == Some("md") {
                out.push(path);
            }
        }
    }
}

pub fn repo_profile(repo: &Path) -> Result<Profile> {
    let raw = git_allowed(repo, &["config", "--get", "repoGuard.profile"], &[0, 1])?;
    if String::from_utf8_lossy(&raw).trim() == "candidate" {
        Ok(Profile::Candidate)
    } else {
        Ok(Profile::Private)
    }
}

pub fn require_clean(repo: &Path) -> Result<()> {
    let out = git(repo, &["status", "--porcelain", "--untracked-files=normal"])?;
    if !String::from_utf8_lossy(&out).trim().is_empty() {
        return Err(GuardError::new(
            "Commit or remove pending work before the public release audit.",
        ));
    }
    Ok(())
}

pub fn require_git_hooks(repo: Option<&Path>) -> Result<()> {
    let out = run(
        &["git".to_string(), "--version".to_string()],
        repo,
        None,
        &[0],
        None,
    )?
    .stdout;
    let text = String::from_utf8_lossy(&out);
    static GIT_VER_RE: OnceLock<std::result::Result<Regex, String>> = OnceLock::new();
    let re = cached_regex(&GIT_VER_RE, r"(\d+)\.(\d+)")?;
    let valid = re
        .captures(&text)
        .ok()
        .flatten()
        .and_then(|caps| {
            let major: u32 = caps.get(1)?.as_str().parse().ok()?;
            let minor: u32 = caps.get(2)?.as_str().parse().ok()?;
            Some((major, minor) >= (2, 54))
        })
        .unwrap_or(false);
    if !valid {
        return Err(GuardError::new(
            "Hook installation needs Git 2.54 or newer. Existing hooks were preserved.",
        ));
    }
    Ok(())
}

pub fn github_name(repo: &Path) -> Result<String> {
    static GITHUB_REMOTE_RE: OnceLock<std::result::Result<Regex, String>> = OnceLock::new();
    let out = git(repo, &["remote", "get-url", "origin"])?;
    let remote = String::from_utf8_lossy(&out).trim().to_string();
    let re = cached_regex(
        &GITHUB_REMOTE_RE,
        r"^(?:https://github\.com/|git@github\.com:)([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?$",
    )?;
    let caps = re.captures(&remote).ok().flatten().ok_or_else(|| {
        GuardError::new("origin must be a GitHub repository URL without credentials.")
    })?;
    let name = caps.get(1).ok_or_else(|| {
        GuardError::new("origin must be a GitHub repository URL without credentials.")
    })?;
    Ok(name.as_str().to_string())
}

pub fn gh_json(repo: &Path, endpoint: &str, pages: bool) -> Result<serde_json::Value> {
    let mut args = vec!["gh".to_string(), "api".to_string(), endpoint.to_string()];
    if pages {
        args.push("--paginate".to_string());
        args.push("--slurp".to_string());
    }
    let out = run(&args, Some(repo), None, &[0], None)?.stdout;
    Ok(serde_json::from_slice(&out)?)
}

pub fn real_gh() -> Result<String> {
    if let Ok(gh) = env::var("REPO_GUARD_GH")
        && !gh.is_empty()
    {
        return Ok(gh);
    }
    let shim_real = shim_path().canonicalize().ok();
    let actions_real = home_dir()
        .join("Work/agent_config/shims/gh")
        .canonicalize()
        .ok();
    let path_var = env::var("PATH").unwrap_or_default();
    for dir in env::split_paths(&path_var) {
        let candidate = dir.join("gh");
        if candidate.is_file() && is_executable(&candidate) {
            let resolved = candidate.canonicalize().ok();
            if resolved != shim_real && resolved != actions_real {
                return Ok(candidate.to_string_lossy().to_string());
            }
        }
    }
    Err(GuardError::new(
        "No gh command was found after the repo-guard wrapper.",
    ))
}

pub fn is_executable(path: &Path) -> bool {
    fs::metadata(path)
        .map(|m| m.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

pub fn shell_quote(s: &str) -> String {
    if !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"@%_+=:,./-".contains(&b))
    {
        return s.to_string();
    }
    format!("'{}'", s.replace('\'', "'\"'\"'"))
}

pub fn shell_join(args: &[String]) -> String {
    args.iter()
        .map(|a| shell_quote(a))
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn run_streams_large_stdin_and_stdout_without_pipe_deadlock() -> Result<()> {
        // 256 KiB exceeds the 64 KiB Linux pipe buffer by 4x on both stdin and stdout.
        let payload: Vec<u8> = (0..262_144).map(|i| b'a' + (i % 26) as u8).collect();
        let out = run(&["cat".to_string()], None, Some(&payload), &[0], None)?;
        assert_eq!(out.stdout.len(), payload.len());
        assert_eq!(out.stdout, payload);
        Ok(())
    }

    #[test]
    fn remote_forms_of_one_repository_normalize_to_one_identity() {
        let base = Path::new("/nonexistent-base");
        for url in [
            "https://github.com/Example-Owner/demo.git",
            "https://github.com/example-owner/demo",
            "https://token@github.com/Example-Owner/demo.git/",
            "git@github.com:Example-Owner/demo.git",
            "ssh://git@github.com:22/Example-Owner/demo",
        ] {
            assert_eq!(
                normalize_remote(url, base),
                "github.com/example-owner/demo",
                "{url}"
            );
        }
        assert_ne!(
            normalize_remote("https://github.com/other/demo", base),
            normalize_remote("https://github.com/example-owner/demo", base)
        );
        assert_eq!(
            normalize_remote("/srv/git/demo.git", base),
            normalize_remote("file:///srv/git/demo", base)
        );
        assert_eq!(
            normalize_remote("../demo.git", Path::new("/srv/git/x")),
            "file:/srv/git/x/../demo"
        );
    }
}
