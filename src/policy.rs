use crate::process::{cached_regex, config_dir, git_allowed, github_name};
use crate::types::{Finding, GuardError, Result};
use fancy_regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::Path;
use std::sync::OnceLock;

pub const SENSITIVE_DIRS: &[&str] = &[
    ".worktrees",
    ".claude",
    "worktree-archive",
    ".playwright-cli",
    ".proof",
];

pub const MAX_STAGED_BYTES: usize = 5 * 1024 * 1024;

pub const WORKTREE_PATH_PATTERN: &str = r"(?i)(?<![\w.-])\.worktrees[\\/]+(?!(?:(?:example|sample|demo)(?:[-_][a-z0-9_.-]+)?|feature(?:-[ab])?)[\\/])[a-z0-9][a-z0-9_.-]*[\\/]+[a-z0-9_.-]+";
pub const TAILSCALE_URL_PATTERN: &str = r"(?i)(?<![A-Za-z0-9_.-])(?!(?:example|sample|placeholder|host|node|myhost|your-host|box)\.)[a-z0-9-]+(?:\.[a-z0-9-]+)*\.ts\.net\b";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicAuthor {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Policy {
    #[serde(default)]
    pub version: Option<u32>,
    #[serde(default)]
    pub private_terms: Vec<String>,
    #[serde(default)]
    pub private_words: Vec<String>,
    #[serde(default)]
    pub private_domains: Vec<String>,
    #[serde(default)]
    pub private_emails: Vec<String>,
    #[serde(default)]
    pub private_repo_owner: String,
    #[serde(default)]
    pub personal_path_patterns: Vec<String>,
    #[serde(default)]
    pub public_terms: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub public_repositories: Vec<String>,
    #[serde(default)]
    pub public_authors: Vec<PublicAuthor>,
    #[serde(default)]
    pub public_repository: Option<String>,
    /// The repository's current GitHub name when it differs from the planned name.
    /// Its own URLs are not private links.
    #[serde(skip)]
    pub current_repository: Option<String>,
}

pub fn load_policy() -> Result<Policy> {
    let path = config_dir().join("policy.toml");
    if !path.is_file() {
        return Err(GuardError::new(format!(
            "No policy at {}. Run repo-guard install.",
            path.display()
        )));
    }
    let text = fs::read_to_string(&path)?;
    let policy: Policy = toml::from_str(&text)?;
    Ok(policy)
}

pub fn scoped_policy(repo: Option<&Path>, target: Option<&str>) -> Result<Policy> {
    let mut cfg = load_policy()?;
    if let Some(t) = target {
        cfg.public_repository = Some(t.to_string());
    } else if let Some(r) = repo {
        // The planned public name (`init --target`) wins over origin: a repository can
        // be staged under a temporary name and renamed to its planned name later.
        let raw = git_allowed(
            r,
            &["config", "--get", "repoGuard.publicRepository"],
            &[0, 1],
        )?;
        let planned = String::from_utf8_lossy(&raw).trim().to_string();
        let current = github_name(r).ok();
        if planned.is_empty() {
            cfg.public_repository = current;
        } else {
            cfg.public_repository = Some(planned);
            cfg.current_repository = current;
        }
    }
    if let Some(repo_key) = cfg.public_repository.clone() {
        let mut allowed: HashSet<String> = HashSet::new();
        for (key, terms) in &cfg.public_terms {
            if key.eq_ignore_ascii_case(&repo_key) {
                for term in terms {
                    allowed.insert(term.to_lowercase());
                }
            }
        }
        if !allowed.is_empty() {
            cfg.private_terms
                .retain(|t| !allowed.contains(&t.to_lowercase()));
            cfg.private_words
                .retain(|t| !allowed.contains(&t.to_lowercase()));
        }
    }
    Ok(cfg)
}

fn regex_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 2);
    for ch in s.chars() {
        if matches!(
            ch,
            '\\' | '.'
                | '+'
                | '*'
                | '?'
                | '('
                | ')'
                | '|'
                | '['
                | ']'
                | '{'
                | '}'
                | '^'
                | '$'
                | '#'
                | '-'
        ) {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

#[derive(Debug)]
pub struct PrivacyScanner {
    rules: Vec<(&'static str, Regex)>,
    /// `github.com/owner/name` forms of the planned and current repository names.
    own_repos: Vec<String>,
}

impl PrivacyScanner {
    pub fn compile(config: &Policy) -> Result<Self> {
        let mut rules: Vec<(&'static str, Regex)> = Vec::new();
        if !config.private_terms.is_empty() {
            let mut terms = config.private_terms.clone();
            terms.sort_by_key(|t| std::cmp::Reverse(t.len()));
            let joined = terms
                .iter()
                .map(|t| regex_escape(t))
                .collect::<Vec<_>>()
                .join("|");
            let re = Regex::new(&format!("(?i){joined}"))
                .map_err(|e| GuardError::new(format!("Invalid private_terms regex: {e}")))?;
            rules.push(("private-name", re));
        }
        if !config.private_words.is_empty() {
            let mut words = config.private_words.clone();
            words.sort_by_key(|t| std::cmp::Reverse(t.len()));
            let joined = words
                .iter()
                .map(|t| regex_escape(t))
                .collect::<Vec<_>>()
                .join("|");
            let re = Regex::new(&format!(
                r"(?i)(?<![A-Za-z0-9])(?:{joined})(?-i:(?![a-z0-9]))"
            ))
            .map_err(|e| GuardError::new(format!("Invalid private_words regex: {e}")))?;
            rules.push(("private-name", re));
        }
        if !config.private_domains.is_empty() {
            let mut domains = config.private_domains.clone();
            domains.sort_by_key(|t| std::cmp::Reverse(t.len()));
            let joined = domains
                .iter()
                .map(|t| regex_escape(t))
                .collect::<Vec<_>>()
                .join("|");
            let re = Regex::new(&format!(
                r"(?i)(?<![A-Za-z0-9_-])(?:{joined})(?![A-Za-z0-9-])"
            ))
            .map_err(|e| GuardError::new(format!("Invalid private_domains regex: {e}")))?;
            rules.push(("private-domain", re));
        }
        rules.push((
            "private-domain",
            Regex::new(TAILSCALE_URL_PATTERN)
                .map_err(|e| GuardError::new(format!("Invalid tailscale regex: {e}")))?,
        ));
        if !config.private_emails.is_empty() {
            let mut emails = config.private_emails.clone();
            emails.sort_by_key(|t| std::cmp::Reverse(t.len()));
            let joined = emails
                .iter()
                .map(|t| regex_escape(t))
                .collect::<Vec<_>>()
                .join("|");
            let re = Regex::new(&format!("(?i){joined}"))
                .map_err(|e| GuardError::new(format!("Invalid private_emails regex: {e}")))?;
            rules.push(("private-email", re));
        }
        if !config.private_repo_owner.is_empty() {
            let owner = regex_escape(&config.private_repo_owner);
            let re = Regex::new(&format!(
                r"(?i)(?:(?<![\w.-])|(?<=www\.))github\.com[:/]{owner}/[A-Za-z0-9_.-]+"
            ))
            .map_err(|e| GuardError::new(format!("Invalid private_repo_owner regex: {e}")))?;
            rules.push(("private-repo-url", re));
        }
        for pat in &config.personal_path_patterns {
            let pattern = if pat.starts_with("(?i)") {
                pat.clone()
            } else {
                format!("(?i){pat}")
            };
            let re = Regex::new(&pattern).map_err(|e| {
                GuardError::new(format!("Invalid personal_path_patterns regex: {e}"))
            })?;
            rules.push(("personal-path", re));
        }
        rules.push((
            "worktree-path",
            Regex::new(WORKTREE_PATH_PATTERN)
                .map_err(|e| GuardError::new(format!("Invalid worktree regex: {e}")))?,
        ));

        let own_repos = [&config.public_repository, &config.current_repository]
            .into_iter()
            .flatten()
            .map(String::as_str)
            .chain(config.public_repositories.iter().map(String::as_str))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|r| {
                let lower = r.to_lowercase();
                let trimmed = lower
                    .strip_prefix("https://")
                    .or_else(|| lower.strip_prefix("http://"))
                    .unwrap_or(&lower)
                    .trim_end_matches('/');
                let trimmed = trimmed.strip_suffix(".git").unwrap_or(trimmed);
                if trimmed.starts_with("github.com/") {
                    trimmed.to_string()
                } else {
                    format!("github.com/{trimmed}")
                }
            })
            .collect();
        Ok(Self { rules, own_repos })
    }

    pub fn scan(&self, text: &str, path: &str) -> Vec<Finding> {
        let mut output = Vec::new();
        let mut seen: HashSet<(&'static str, usize)> = HashSet::new();
        // Scan one line at a time. No rule spans a newline, and fancy_regex counts its
        // backtrack limit over a whole search: one search over megabytes of text exceeds
        // it, and the iterator then returns the same error forever.
        for (index, line) in text.split('\n').enumerate() {
            let line_no = index + 1;
            for (name, compiled) in &self.rules {
                for mat in compiled.find_iter(line) {
                    // A failed search is not a clean result: report it, never skip it.
                    let Ok(mat) = mat else {
                        if seen.insert(("scan-incomplete", line_no)) {
                            output.push(Finding::new("scan-incomplete", path, line_no, ""));
                        }
                        break;
                    };
                    if *name == "private-repo-url" {
                        let normalized = mat
                            .as_str()
                            .replace("github.com:", "github.com/")
                            .to_lowercase();
                        let stripped = normalized.strip_suffix(".git").unwrap_or(&normalized);
                        if self.own_repos.iter().any(|own| own == stripped) {
                            continue;
                        }
                    }
                    if seen.insert((*name, line_no)) {
                        output.push(Finding::new(*name, path, line_no, ""));
                    }
                }
            }
        }
        output
    }
}

pub fn privacy(text: &str, path: &str, config: &Policy) -> Result<Vec<Finding>> {
    let scanner = PrivacyScanner::compile(config)?;
    Ok(scanner.scan(text, path))
}

pub fn privacy_history(text: &str, config: &Policy) -> Result<Vec<Finding>> {
    static GUARD_COMMIT_RE: OnceLock<std::result::Result<Regex, String>> = OnceLock::new();
    static HUNK_RE: OnceLock<std::result::Result<Regex, String>> = OnceLock::new();
    let scanner = PrivacyScanner::compile(config)?;
    let guard_commit_re = cached_regex(&GUARD_COMMIT_RE, r"^guard-commit:([0-9a-f]{40,64})$")?;
    let hunk_re = cached_regex(&HUNK_RE, r"^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@")?;

    let mut output = Vec::new();
    let mut commit = String::new();
    let mut path = "commit message".to_string();
    let mut _old_line: usize = 0;
    let mut new_line: usize = 0;
    let mut in_diff = false;
    let mut chunk_lines: Vec<String> = Vec::new();
    let mut chunk_numbers: Vec<usize> = Vec::new();

    let flush = |chunk_lines: &mut Vec<String>,
                 chunk_numbers: &mut Vec<usize>,
                 path: &str,
                 commit: &str,
                 output: &mut Vec<Finding>| {
        if chunk_lines.is_empty() {
            return;
        }
        let joined = chunk_lines.join("\n");
        for mut item in scanner.scan(&joined, path) {
            if item.line > 0 && item.line <= chunk_numbers.len() {
                item.line = chunk_numbers[item.line - 1];
            }
            item.commit = commit.to_string();
            output.push(item);
        }
        chunk_lines.clear();
        chunk_numbers.clear();
    };

    for line in text.lines() {
        if line.starts_with("guard-commit:") && guard_commit_re.is_match(line).unwrap_or(false) {
            flush(
                &mut chunk_lines,
                &mut chunk_numbers,
                &path,
                &commit,
                &mut output,
            );
            commit = line
                .split_once(':')
                .map(|(_, c)| c.to_string())
                .unwrap_or_default();
            path = "commit message".to_string();
            in_diff = false;
            continue;
        }
        if line.starts_with("diff --git ") {
            flush(
                &mut chunk_lines,
                &mut chunk_numbers,
                &path,
                &commit,
                &mut output,
            );
            in_diff = true;
            _old_line = 0;
            new_line = 0;
            continue;
        }
        if let Some(rest) = line.strip_prefix("--- a/") {
            flush(
                &mut chunk_lines,
                &mut chunk_numbers,
                &path,
                &commit,
                &mut output,
            );
            path = rest.to_string();
            continue;
        }
        if let Some(rest) = line.strip_prefix("+++ b/") {
            flush(
                &mut chunk_lines,
                &mut chunk_numbers,
                &path,
                &commit,
                &mut output,
            );
            path = rest.to_string();
            for mut item in scanner.scan(&path, "Git path") {
                item.commit = commit.clone();
                output.push(item);
            }
            continue;
        }
        if line.starts_with("@@ ")
            && let Ok(Some(caps)) = hunk_re.captures(line)
        {
            _old_line = caps
                .get(1)
                .and_then(|m| m.as_str().parse().ok())
                .unwrap_or(0);
            new_line = caps
                .get(2)
                .and_then(|m| m.as_str().parse().ok())
                .unwrap_or(0);
            continue;
        }
        let number: usize;
        let content: &str;
        if in_diff {
            if let Some(rest) = line.strip_prefix('+') {
                number = new_line;
                new_line += 1;
                content = rest;
            } else if line.starts_with('-') {
                _old_line += 1;
                continue;
            } else if let Some(rest) = line.strip_prefix(' ') {
                number = new_line;
                new_line += 1;
                _old_line += 1;
                content = rest;
            } else {
                continue;
            }
        } else {
            number = 0;
            content = line;
        }
        chunk_lines.push(content.to_string());
        chunk_numbers.push(number);
    }
    flush(
        &mut chunk_lines,
        &mut chunk_numbers,
        &path,
        &commit,
        &mut output,
    );
    Ok(output)
}

pub fn root_ignored_local(repo: &Path) -> Vec<&'static str> {
    let ignore = repo.join(".gitignore");
    if !ignore.is_file() {
        return Vec::new();
    }
    if let Ok(bytes) = fs::read(&ignore) {
        let text = String::from_utf8_lossy(&bytes);
        for line in text.lines() {
            if matches!(line.trim(), "/local/" | "local/" | "/local") {
                return vec!["local"];
            }
        }
    }
    Vec::new()
}

pub fn sensitive_name(name: &str, ignored_dirs: &[&str]) -> bool {
    let parts: Vec<String> = Path::new(name)
        .components()
        .map(|c| c.as_os_str().to_string_lossy().to_lowercase())
        .collect();
    if parts.len() > 1 {
        for part in &parts[..parts.len() - 1] {
            if SENSITIVE_DIRS.contains(&part.as_str()) || ignored_dirs.contains(&part.as_str()) {
                return true;
            }
        }
    }
    let leaf = parts.last().map(|s| s.as_str()).unwrap_or("");
    if leaf == ".env" {
        return true;
    }
    if leaf.starts_with(".env.")
        && !(leaf.ends_with(".example") || leaf.ends_with(".sample") || leaf.ends_with(".template"))
    {
        return true;
    }
    static KEY_RE: OnceLock<Option<Regex>> = OnceLock::new();
    KEY_RE
        .get_or_init(|| {
            Regex::new(
                r"^(?:id_(?:rsa|ed25519|ecdsa)|.*(?:private[-_]?key|credentials)\.(?:pem|key|json)|.*\.(?:p12|pfx))$",
            )
            .ok()
        })
        .as_ref()
        .is_some_and(|re| re.is_match(leaf).unwrap_or(false))
}
