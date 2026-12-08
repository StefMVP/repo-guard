use crate::check::{
    AuthorApprovalRecord, AuthorIdentity, author_findings, check, staged_blobs,
    strip_leading_newlines,
};
use crate::policy::{Policy, privacy, scoped_policy};
use crate::process::{
    cached_regex, cli_path, ensure_state_dir, gh_json, git, git_allowed, github_name, load_json,
    policy_hash, repo_profile, require_clean, require_git_hooks, run, save_json, sha256_hex,
    shell_join, skill_dir, state_dir,
};
use crate::report;
use crate::scanner::scanner;
use crate::types::{
    ApprovalKind, AuditScope, Finding, GuardError, HistoryStatus, HookEvent, Profile, Result,
    ReviewDecision, ScanMode, Severity,
};

const MAX_GITHUB_DESCRIPTION_CHARS: usize = 100;
use fancy_regex::Regex;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::env;
use std::fs;
use std::io::{BufRead, Cursor, Read};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;
use zip::ZipArchive;

const MANUAL_SURFACES: &[&str] = &[
    "Architecture, configuration and comments: prefer code, lint and real tests",
    "Configuration and portability: hardcoded identities, paths, hosts, tools and tunable numbers",
    "README: concise user tasks; no audit narration or development checklist",
    "GitHub description, relevant topics and optional website",
    "Useful screenshots or example output with public sample data",
    "License and contribution rights",
    "Local check evidence, installation and package contents; Actions may stay disabled",
    "Images and historical media",
    "Wiki, discussions, attachments, and Pages",
];

fn scanning_off(repository: &Value) -> Vec<&'static str> {
    let state = repository.get("security_and_analysis");
    let mut off = Vec::new();
    for key in ["secret_scanning", "secret_scanning_push_protection"] {
        let enabled = state
            .and_then(|s| s.get(key))
            .and_then(|k| k.get("status"))
            .and_then(|v| v.as_str())
            == Some("enabled");
        if !enabled {
            off.push(key);
        }
    }
    off
}

pub fn enable(repo: &Path, profile: Profile, allow_private: bool) -> Result<Value> {
    require_git_hooks(Some(repo))?;
    if matches!(profile, Profile::Private) && repo_profile(repo)?.is_candidate() && !allow_private {
        return Err(GuardError::new(
            "This checkout has the candidate profile. Add --allow-private to lower it to private.",
        ));
    }
    git(
        repo,
        &["config", "--local", "repoGuard.profile", profile.as_str()],
    )?;
    let cli = cli_path().to_string_lossy().to_string();
    for event in HookEvent::ALL {
        let ev = event.as_str();
        let key = format!("hook.repo-guard-{ev}");
        git(repo, &["config", "--local", &format!("{key}.event"), ev])?;
        let cmd = shell_join(&[cli.clone(), "hook".to_string(), ev.to_string()]);
        git(
            repo,
            &["config", "--local", &format!("{key}.command"), &cmd],
        )?;
    }
    let hooks: Vec<&str> = HookEvent::ALL.iter().map(|e| e.as_str()).collect();
    Ok(json!({
        "profile": profile.as_str(),
        "hooks": hooks,
    }))
}

pub fn enable_global() -> Result<Value> {
    require_git_hooks(None)?;
    let cli = cli_path().to_string_lossy().to_string();
    for event in HookEvent::ALL {
        let ev = event.as_str();
        let key = format!("hook.repo-guard-{ev}");
        run(
            &[
                "git".to_string(),
                "config".to_string(),
                "--global".to_string(),
                format!("{key}.event"),
                ev.to_string(),
            ],
            None,
            None,
            &[0],
            None,
        )?;
        let cmd = shell_join(&[cli.clone(), "hook".to_string(), ev.to_string()]);
        run(
            &[
                "git".to_string(),
                "config".to_string(),
                "--global".to_string(),
                format!("{key}.command"),
                cmd,
            ],
            None,
            None,
            &[0],
            None,
        )?;
    }
    let hooks: Vec<&str> = HookEvent::ALL.iter().map(|e| e.as_str()).collect();
    Ok(json!({
        "scope": "global",
        "default_profile": "private",
        "hooks": hooks,
    }))
}

pub fn init_repo(repo: &Path, target: &str) -> Result<Value> {
    static OWNER_REPO_RE: OnceLock<std::result::Result<Regex, String>> = OnceLock::new();
    let re = cached_regex(&OWNER_REPO_RE, r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")?;
    if !re.is_match(target).unwrap_or(false) {
        return Err(GuardError::new(
            "Use an exact OWNER/REPO as the planned target.",
        ));
    }
    let owner = target.split('/').next().unwrap_or("");
    let noreply = format!("{owner}@users.noreply.github.com");
    git(repo, &["config", "--local", "user.name", owner])?;
    git(repo, &["config", "--local", "user.email", &noreply])?;
    git(
        repo,
        &["config", "--local", "repoGuard.publicRepository", target],
    )?;
    let enabled = enable(repo, Profile::Candidate, false)?;
    Ok(json!({
        "repo": repo.to_string_lossy(),
        "target": target,
        "author": format!("{owner} <{noreply}>"),
        "profile": enabled["profile"],
        "hooks": enabled["hooks"],
    }))
}

pub fn clean_history(repo: &Path, destination: &Path, confirm: &str) -> Result<Value> {
    static TARGET_RE: OnceLock<std::result::Result<Regex, String>> = OnceLock::new();
    require_clean(repo)?;
    let target_re = cached_regex(&TARGET_RE, r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")?;
    let name = match github_name(repo) {
        Ok(origin_name) => {
            if !confirm.eq_ignore_ascii_case(&origin_name) {
                return Err(GuardError::new(
                    "Confirm the source OWNER/REPO for the requested history removal.",
                ));
            }
            if gh_json(repo, &format!("repos/{origin_name}"), false)?["private"].as_bool()
                != Some(true)
            {
                return Err(GuardError::new(
                    "This first-release command requires a private source repository.",
                ));
            }
            origin_name
        }
        Err(_) => {
            if !target_re.is_match(confirm).unwrap_or(false) {
                return Err(GuardError::new(
                    "Confirm the target OWNER/REPO for the requested history removal.",
                ));
            }
            confirm.to_string()
        }
    };
    let abs_dest = if destination.is_absolute() {
        destination.to_path_buf()
    } else {
        env::current_dir()?.join(destination)
    };
    if abs_dest.exists() || abs_dest.symlink_metadata().is_ok() {
        return Err(GuardError::new(
            "Use a new destination directory for the clean history.",
        ));
    }
    let resolved_dest = normalize_nonexistent(&abs_dest);
    let resolved_repo = repo.canonicalize().unwrap_or_else(|_| repo.to_path_buf());
    if resolved_dest.starts_with(&resolved_repo) {
        let workspaces = resolved_repo.join(".worktrees");
        let ignored = run(
            &[
                "git".to_string(),
                "check-ignore".to_string(),
                "-q".to_string(),
                "--".to_string(),
                ".worktrees/".to_string(),
            ],
            Some(repo),
            None,
            &[0, 1],
            None,
        )?
        .status
        .code()
            == Some(0);
        if !resolved_dest.starts_with(&workspaces) || !ignored {
            return Err(GuardError::new(
                "Use an ignored .worktrees directory or a separate destination.",
            ));
        }
    }

    let raw_tree = git(repo, &["ls-tree", "-rz", "HEAD"])?;
    let mut entries: Vec<(String, String)> = Vec::new();
    for entry in raw_tree.split(|&b| b == 0) {
        if entry.is_empty() {
            continue;
        }
        let tab = entry
            .iter()
            .position(|&b| b == b'\t')
            .ok_or_else(|| GuardError::new("Malformed ls-tree entry."))?;
        let meta = String::from_utf8_lossy(&entry[..tab]);
        let filename = String::from_utf8_lossy(&entry[tab + 1..]).to_string();
        let parts: Vec<&str> = meta.split_whitespace().collect();
        if parts.len() < 3 {
            continue;
        }
        let mode = parts[0];
        let kind = parts[1];
        if kind != "blob" || !matches!(mode, "100644" | "100755" | "120000") {
            return Err(GuardError::new(
                "Review submodules separately before making a clean release copy.",
            ));
        }
        let path = Path::new(&filename);
        let invalid = path.is_absolute()
            || path.components().any(|c| match c {
                Component::ParentDir => true,
                Component::Normal(os) => os.to_string_lossy().eq_ignore_ascii_case(".git"),
                Component::CurDir | Component::RootDir | Component::Prefix(_) => false,
            });
        if invalid {
            return Err(GuardError::new(
                "A tracked path cannot be copied into the release checkout.",
            ));
        }
        entries.push((filename, mode.to_string()));
    }

    let names: Vec<String> = entries.iter().map(|(n, _)| n.clone()).collect();
    let blobs: HashMap<String, Vec<u8>> = staged_blobs(repo, &names)?.into_iter().collect();
    let identity = gh_json(repo, "user", false)?;
    let login = identity["login"]
        .as_str()
        .ok_or_else(|| GuardError::new("GitHub user login missing."))?;
    let id = &identity["id"];
    let email = format!("{id}+{login}@users.noreply.github.com");

    fs::create_dir_all(&resolved_dest)?;
    let _ = fs::set_permissions(&resolved_dest, fs::Permissions::from_mode(0o700));
    git(&resolved_dest, &["init", "-q", "--initial-branch=main"])?;

    let exclude_raw = git(repo, &["rev-parse", "--git-path", "info/exclude"])?;
    let exclude_path_raw = PathBuf::from(String::from_utf8_lossy(&exclude_raw).trim());
    let exclude = if exclude_path_raw.is_absolute() {
        exclude_path_raw
    } else {
        repo.join(exclude_path_raw)
    };
    if exclude.is_file() {
        let content = fs::read(&exclude)?;
        fs::write(resolved_dest.join(".git/info/exclude"), content)?;
    }

    for (filename, mode) in &entries {
        let target = resolved_dest.join(filename);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        let content = &blobs[filename];
        if mode == "120000" {
            let link_target = String::from_utf8_lossy(content).to_string();
            symlink(&link_target, &target)?;
        } else {
            fs::write(&target, content)?;
            let perm = if mode == "100755" { 0o755 } else { 0o644 };
            fs::set_permissions(&target, fs::Permissions::from_mode(perm))?;
        }
    }

    for chunk in entries.chunks(100) {
        let mut args = vec!["--literal-pathspecs", "add", "-f", "--"];
        for (filename, _) in chunk {
            args.push(filename.as_str());
        }
        git(&resolved_dest, &args)?;
    }
    let tree = String::from_utf8_lossy(&git(&resolved_dest, &["write-tree"])?)
        .trim()
        .to_string();
    let source_tree = String::from_utf8_lossy(&git(repo, &["rev-parse", "HEAD^{tree}"])?)
        .trim()
        .to_string();
    if tree != source_tree {
        return Err(GuardError::new(
            "The release tree differs from the source. Inspect the new copy before use.",
        ));
    }
    git(&resolved_dest, &["config", "user.name", login])?;
    git(&resolved_dest, &["config", "user.email", &email])?;

    let mut id_env: BTreeMap<String, String> = env::vars().collect();
    id_env.insert("GIT_AUTHOR_NAME".to_string(), login.to_string());
    id_env.insert("GIT_AUTHOR_EMAIL".to_string(), email.clone());
    id_env.insert("GIT_COMMITTER_NAME".to_string(), login.to_string());
    id_env.insert("GIT_COMMITTER_EMAIL".to_string(), email);
    let commit_out = run(
        &[
            "git".to_string(),
            "-c".to_string(),
            "commit.gpgsign=false".to_string(),
            "commit-tree".to_string(),
            tree,
            "-m".to_string(),
            "Initial commit".to_string(),
        ],
        Some(&resolved_dest),
        None,
        &[0],
        Some(&id_env),
    )?
    .stdout;
    let commit = String::from_utf8_lossy(&commit_out).trim().to_string();
    git(&resolved_dest, &["update-ref", "refs/heads/main", &commit])?;
    git(
        &resolved_dest,
        &["config", "--local", "repoGuard.publicRepository", &name],
    )?;
    enable(&resolved_dest, Profile::Candidate, false)?;

    let source_head = String::from_utf8_lossy(&git(repo, &["rev-parse", "HEAD"])?)
        .trim()
        .to_string();
    let record = json!({
        "source_repository": name,
        "source_head": source_head,
        "destination": resolved_dest.to_string_lossy(),
        "head": commit,
        "tracked_files": entries.len(),
        "needs_release_review": true,
    });
    save_json(
        &ensure_state_dir(&resolved_dest)?.join("clean-source.json"),
        &record,
    )?;
    Ok(record)
}

fn normalize_nonexistent(path: &Path) -> PathBuf {
    let mut existing = path.to_path_buf();
    let mut tail = Vec::new();
    while !existing.exists() {
        if let Some(name) = existing.file_name() {
            tail.push(name.to_os_string());
        } else {
            break;
        }
        if !existing.pop() {
            break;
        }
    }
    let mut base = existing.canonicalize().unwrap_or(existing);
    for part in tail.into_iter().rev() {
        base.push(part);
    }
    base
}

pub fn github_surface(repo: &Path) -> Result<Value> {
    let name = github_name(repo)?;
    let mut repository = gh_json(repo, &format!("repos/{name}"), false)?;
    if let Some(obj) = repository.as_object_mut() {
        obj.remove("temp_clone_token");
    }
    let actions_permissions = gh_json(repo, &format!("repos/{name}/actions/permissions"), false)?;
    if !actions_permissions.is_object()
        || actions_permissions
            .get("enabled")
            .and_then(|v| v.as_bool())
            .is_none()
    {
        return Err(GuardError::new("Cannot read GitHub Actions status."));
    }
    let resource_names = [
        "issues?state=all",
        "issues/comments",
        "pulls/comments",
        "comments",
        "releases",
        "actions/runs",
        "actions/artifacts",
    ];
    let mut resources = serde_json::Map::new();
    std::thread::scope(|s| -> Result<()> {
        let handles: Vec<_> = resource_names
            .iter()
            .map(|&res| {
                let sep = if res.contains('?') { '&' } else { '?' };
                let ep = format!("repos/{name}/{res}{sep}per_page=100");
                s.spawn(move || (res, gh_json(repo, &ep, true)))
            })
            .collect();
        for h in handles {
            let (res, val) = h
                .join()
                .map_err(|_| GuardError::new("GitHub API thread panicked."))?;
            resources.insert(res.to_string(), val?);
        }
        Ok(())
    })?;

    let mut pulls = Vec::new();
    if let Some(pages) = resources.get("issues?state=all").and_then(|v| v.as_array()) {
        for page in pages {
            if let Some(items) = page.as_array() {
                for item in items {
                    if item.get("pull_request").is_some()
                        && let Some(num) = item.get("number").and_then(|v| v.as_u64())
                    {
                        pulls.push(num);
                    }
                }
            }
        }
    }
    let mut reviews = serde_json::Map::new();
    std::thread::scope(|s| -> Result<()> {
        let handles: Vec<_> = pulls
            .iter()
            .map(|&num| {
                let ep = format!("repos/{name}/pulls/{num}/reviews?per_page=100");
                s.spawn(move || (num.to_string(), gh_json(repo, &ep, true)))
            })
            .collect();
        for h in handles {
            let (key, val) = h
                .join()
                .map_err(|_| GuardError::new("GitHub review thread panicked."))?;
            reviews.insert(key, val?);
        }
        Ok(())
    })?;
    resources.insert("pulls/reviews".to_string(), Value::Object(reviews));

    Ok(json!({
        "repository": repository,
        "resources": Value::Object(resources),
        "actions_permissions": actions_permissions,
    }))
}

pub fn snapshot(repo: &Path, surface: &Value) -> Result<String> {
    let state = state_dir(repo)?;
    let head = git(repo, &["rev-parse", "HEAD"])?;
    let refs = git(repo, &["for-each-ref", "--format=%(refname) %(objectname)"])?;
    let pub_repo = git_allowed(
        repo,
        &["config", "--get", "repoGuard.publicRepository"],
        &[0, 1],
    )?;
    let p_hash = policy_hash()?;
    let ex: Value = load_json(&state.join("scanner-exceptions.json"))?.unwrap_or_else(|| json!({}));
    let bin: Value = load_json(&state.join("binary-reviews.json"))?.unwrap_or_else(|| json!({}));
    let auth: Value = load_json(&state.join("author-approvals.json"))?.unwrap_or_else(|| json!({}));

    let parts: Vec<Vec<u8>> = vec![
        head,
        refs,
        pub_repo,
        p_hash.into_bytes(),
        canonical_json(surface).into_bytes(),
        canonical_json(&ex).into_bytes(),
        canonical_json(&bin).into_bytes(),
        canonical_json(&auth).into_bytes(),
    ];
    let mut combined = Vec::new();
    for (idx, part) in parts.iter().enumerate() {
        if idx > 0 {
            combined.push(0);
        }
        combined.extend_from_slice(part);
    }
    Ok(sha256_hex(&combined))
}

fn canonical_json(value: &Value) -> String {
    match value {
        Value::Null => "null".to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => serde_json::to_string(s).unwrap_or_default(),
        Value::Array(arr) => {
            let items: Vec<String> = arr.iter().map(canonical_json).collect();
            format!("[{}]", items.join(", "))
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let items: Vec<String> = keys
                .into_iter()
                .map(|k| {
                    format!(
                        "{}: {}",
                        serde_json::to_string(k).unwrap_or_default(),
                        canonical_json(&map[k])
                    )
                })
                .collect();
            format!("{{{}}}", items.join(", "))
        }
    }
}

pub fn surface_text(value: &Value, approved: &[AuthorIdentity]) -> String {
    match value {
        Value::Object(map) => {
            if let (Some(name), Some(email)) = (
                map.get("name").and_then(|v| v.as_str()),
                map.get("email").and_then(|v| v.as_str()),
            ) && approved.iter().any(|a| a.name == name && a.email == email)
            {
                return String::new();
            }
            map.values()
                .map(|v| surface_text(v, approved))
                .collect::<Vec<_>>()
                .join("\n")
        }
        Value::Array(arr) => arr
            .iter()
            .map(|v| surface_text(v, approved))
            .collect::<Vec<_>>()
            .join("\n"),
        Value::String(s) => s.clone(),
        Value::Null | Value::Bool(_) | Value::Number(_) => String::new(),
    }
}

pub fn archive_text(data: &[u8]) -> Result<Vec<u8>> {
    let reader = Cursor::new(data);
    let mut archive = ZipArchive::new(reader)
        .map_err(|_| GuardError::new("A GitHub archive could not be read completely."))?;
    let mut result: Vec<Vec<u8>> = Vec::new();
    let mut total: u64 = 0;
    for i in 0..archive.len() {
        let mut entry = archive
            .by_index(i)
            .map_err(|_| GuardError::new("A GitHub archive could not be read completely."))?;
        total += entry.size();
        if total > 64 * 1024 * 1024 {
            return Err(GuardError::new(
                "A GitHub archive is too large for this audit. Review or remove it first.",
            ));
        }
        if !entry.is_dir() {
            let mut content = Vec::new();
            entry
                .read_to_end(&mut content)
                .map_err(|_| GuardError::new("A GitHub archive could not be read completely."))?;
            if content.contains(&0) {
                return Err(GuardError::new(
                    "A GitHub archive contains binary data. Review or remove it first.",
                ));
            }
            let entry_name = entry
                .name()
                .map_err(|_| GuardError::new("A GitHub archive could not be read completely."))?;
            let mut piece = entry_name.as_bytes().to_vec();
            piece.push(b'\n');
            piece.extend_from_slice(&content);
            result.push(piece);
        }
    }
    Ok(result.join(&b'\n'))
}

fn tree_files(repo: &Path, revision: &str, limit: usize) -> Result<Vec<(String, Vec<u8>)>> {
    let raw = git(repo, &["ls-tree", "-rzl", revision])?;
    let mut entries: Vec<(String, String)> = Vec::new();
    for entry in raw.split(|&b| b == 0) {
        if entry.is_empty() {
            continue;
        }
        let Some(tab) = entry.iter().position(|&b| b == b'\t') else {
            continue;
        };
        let meta = String::from_utf8_lossy(&entry[..tab]);
        let name = String::from_utf8_lossy(&entry[tab + 1..]).to_string();
        let parts: Vec<&str> = meta.split_whitespace().collect();
        if parts.len() >= 4
            && matches!(parts[0], "100644" | "100755")
            && let Ok(sz) = parts[3].parse::<usize>()
            && sz <= limit
        {
            entries.push((name, parts[2].to_string()));
        }
    }
    if entries.is_empty() {
        return Ok(Vec::new());
    }
    let mut req = String::new();
    for (_, oid) in &entries {
        req.push_str(oid);
        req.push('\n');
    }
    let data = run(
        &[
            "git".to_string(),
            "cat-file".to_string(),
            "--batch".to_string(),
        ],
        Some(repo),
        Some(req.as_bytes()),
        &[0],
        None,
    )?
    .stdout;
    let mut cursor = Cursor::new(data);
    let mut output = Vec::with_capacity(entries.len());
    for (name, _) in entries {
        let mut header = String::new();
        cursor.read_line(&mut header)?;
        let parts: Vec<&str> = header.split_whitespace().collect();
        if parts.len() < 3 {
            continue;
        }
        let size: usize = parts[2].parse().unwrap_or(0);
        let mut buf = vec![0u8; size];
        cursor.read_exact(&mut buf)?;
        let mut nl = [0u8; 1];
        let _ = cursor.read_exact(&mut nl);
        output.push((name, buf));
    }
    Ok(output)
}

pub fn configuration(repo: &Path) -> Result<Vec<Value>> {
    let settings: &[(&str, &str)] = &[
        (
            "path",
            r#"(?<![\w.:/~$-])/(?:home|Users|opt|etc|var|srv|mnt|media|tmp|root|usr/local)(?:/[^\s'"`<>()\[\]{},;]*)*"#,
        ),
        ("path", r#"(?<![\w])[A-Za-z]:\\[^\s'"<>]+"#),
        (
            "home-path",
            r#"(?:~|\$HOME|\$\{HOME\})/[^\s'"`<>()\[\]{},;]+"#,
        ),
        (
            "home-path",
            r#"Path\.home\(\)\s*/\s*f?(['"])[^'"]+\1|expanduser\(\s*(['"])[^'"]+\2\)|os\.homedir\(\)"#,
        ),
        ("host", r"\b(?:localhost|127\.0\.0\.1|0\.0\.0\.0)\b"),
        (
            "host",
            r"\b(?:[a-z0-9-]+\.)+(?:local|lan|internal|home\.arpa|ts\.net)\b",
        ),
        (
            "host",
            r"\b(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}\b",
        ),
        ("url", r#"https?://[^\s'"`<>)\]},]+"#),
        ("email", r"(?<![\w.+:/-])[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b"),
        (
            "command",
            r#"\b(?:run|call|check_call|check_output|Popen|spawn|spawnSync|execFile|execFileSync|Command|execa)\(\s*\[?\s*['"]([\w.+-]+)['"]"#,
        ),
        (
            "constant",
            r#"^(?:export\s+)?(?:const\s+|readonly\s+|static\s+|final\s+)*([A-Z][A-Z0-9_]{2,})\s*(?::[^=\n]+)?=\s*['"\[{(\d-]"#,
        ),
        (
            "number",
            r#"(?i)\b(\w*(?:timeout|limit|max|min|size|port|retries|retry|interval|delay|ttl|threshold|batch|depth|days|hours|minutes|seconds|workers|jobs|concurrency)\w*)['"]?\s*[:=]\s*(\d[\d_.]*)\b(?!\s*\*)"#,
        ),
        ("number", r"\b\d+(?:\s*\*\s*1024)+\b"),
    ];
    let mut compiled: Vec<(&str, Regex)> = Vec::with_capacity(settings.len());
    for (k, p) in settings {
        let re = Regex::new(p)
            .map_err(|err| GuardError::new(format!("Invalid setting regex: {err}")))?;
        compiled.push((*k, re));
    }
    static DOC_RE: OnceLock<std::result::Result<Regex, String>> = OnceLock::new();
    static NOT_SETTINGS_RE: OnceLock<std::result::Result<Regex, String>> = OnceLock::new();
    static URL_CREDS_RE: OnceLock<std::result::Result<Regex, String>> = OnceLock::new();
    let doc_re = cached_regex(
        &DOC_RE,
        r"(?i)\.(?:md|markdown|rst|txt|adoc)$|(?:^|/)(?:LICEN[CS]E|COPYING|NOTICE)[^/]*$",
    )?;
    let not_settings_re = cached_regex(
        &NOT_SETTINGS_RE,
        r"(?i)(?:^|/)(?:tests?|testdata|fixtures|__tests__|spec|vendor|node_modules)/|(?:^|/)(?:test_[^/]*|[^/]*_test\.[^/]+|[^/]*\.(?:test|spec)\.[^/]+|conftest\.py)$|(?:^|/)(?:go\.sum|[^/]*\.lock|package-lock\.json|pnpm-lock\.yaml)$",
    )?;
    let url_creds_re = cached_regex(&URL_CREDS_RE, r"^(https?://)[^/@\s]*@")?;

    let doc_kinds = ["path", "home-path", "host"];
    let order = [
        "path",
        "home-path",
        "host",
        "url",
        "email",
        "command",
        "constant",
        "number",
    ];
    let mut found: HashMap<(&str, String), (String, usize, usize)> = HashMap::new();

    for (name, content) in tree_files(repo, "HEAD", 1024 * 1024)? {
        if not_settings_re.is_match(&name).unwrap_or(false) || content.contains(&0) {
            continue;
        }
        let is_doc = doc_re.is_match(&name).unwrap_or(false);
        let text = String::from_utf8_lossy(&content);
        for (idx, line) in text.lines().enumerate() {
            let line_no = idx + 1;
            for (kind, re) in &compiled {
                if is_doc && !doc_kinds.contains(kind) {
                    continue;
                }
                for caps in re.captures_iter(line).map_while(|m| m.ok()) {
                    let mut val = if matches!(*kind, "command" | "constant") {
                        caps.get(1).map(|m| m.as_str()).unwrap_or("").to_string()
                    } else if *kind == "number" && caps.get(2).is_some() {
                        format!(
                            "{}={}",
                            caps.get(1).map(|m| m.as_str()).unwrap_or(""),
                            caps.get(2).map(|m| m.as_str()).unwrap_or("")
                        )
                    } else {
                        caps.get(0).map(|m| m.as_str()).unwrap_or("").to_string()
                    };
                    if *kind == "url" {
                        val = url_creds_re.replace(&val, "$1").to_string();
                        if let Some((before, _)) = val.split_once('?') {
                            val = before.to_string();
                        }
                        if let Some((before, _)) = val.split_once('#') {
                            val = before.to_string();
                        }
                    }
                    if val.len() > 160 {
                        val = val.chars().take(160).collect();
                    }
                    let entry = found
                        .entry((*kind, val))
                        .or_insert_with(|| (name.clone(), line_no, 0));
                    entry.2 += 1;
                }
            }
        }
    }

    let mut items: Vec<(&str, String, String, usize, usize)> = found
        .into_iter()
        .map(|((k, v), (p, l, c))| (k, v, p, l, c))
        .collect();
    items.sort_by(|a, b| {
        let ia = order.iter().position(|&x| x == a.0).unwrap_or(99);
        let ib = order.iter().position(|&x| x == b.0).unwrap_or(99);
        (ia, &a.2, a.3).cmp(&(ib, &b.2, b.3))
    });
    Ok(items
        .into_iter()
        .map(|(kind, value, path, line, count)| {
            json!({
                "kind": kind,
                "value": value,
                "path": path,
                "line": line,
                "count": count,
            })
        })
        .collect())
}

fn write_report(repo: &Path, audit: &Value) -> Result<String> {
    let state = ensure_state_dir(repo)?;
    let dest = state.join("report.html");
    let record: Value = load_json(&state.join("review.json"))?.unwrap_or_else(|| json!({}));
    let source = state.join("review.html");
    let valid = record.get("snapshot") == audit.get("snapshot")
        && source.is_file()
        && sha256_hex(&fs::read(&source)?) == record["report_sha256"].as_str().unwrap_or("");
    let review_text = if valid {
        Some(fs::read_to_string(&source)?)
    } else {
        None
    };
    let decision = if valid {
        match record["decision"].as_str() {
            Some("ready") => Some(ReviewDecision::Ready),
            Some("blocked") => Some(ReviewDecision::Blocked),
            _ => None,
        }
    } else {
        None
    };
    let doc = report::render(audit, review_text.as_deref(), decision)?;
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    }
    fs::write(&dest, doc)?;
    let _ = fs::set_permissions(&dest, fs::Permissions::from_mode(0o600));
    Ok(dest.to_string_lossy().to_string())
}

pub fn prepare(repo: &Path, local_only: bool, target: Option<&str>) -> Result<Value> {
    require_clean(repo)?;
    if target.is_some() && !local_only {
        return Err(GuardError::new(
            "--target is for a local-only audit before repository creation.",
        ));
    }
    if let Some(t) = target {
        static TARGET_RE: OnceLock<std::result::Result<Regex, String>> = OnceLock::new();
        let re = cached_regex(&TARGET_RE, r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")?;
        if !re.is_match(t).unwrap_or(false) {
            return Err(GuardError::new(
                "Use an exact OWNER/REPO as the planned target.",
            ));
        }
    }
    if String::from_utf8_lossy(&git(repo, &["rev-parse", "--is-shallow-repository"])?).trim()
        == "true"
    {
        return Err(GuardError::new(
            "Full history is required. Fetch the complete repository before this audit.",
        ));
    }
    let current_raw = git_allowed(repo, &["config", "--get", "repoGuard.profile"], &[0, 1])?;
    let current = String::from_utf8_lossy(&current_raw).trim().to_string();

    let scope = if local_only {
        AuditScope::Local
    } else {
        AuditScope::Full
    };

    let surface = match scope {
        AuditScope::Local => {
            let source: Value = load_json(&state_dir(repo)?.join("clean-source.json"))?
                .unwrap_or_else(|| json!({}));
            let name = if let Some(t) = target {
                t.to_string()
            } else if let Some(sr) = source["source_repository"].as_str() {
                sr.to_string()
            } else {
                github_name(repo).map_err(|_| {
                    GuardError::new(
                        "No origin remote found. Pass --target OWNER/REPO for a local-only audit before repository creation.",
                    )
                })?
            };
            git(
                repo,
                &["config", "--local", "repoGuard.publicRepository", &name],
            )?;
            json!({
                "repository": {"full_name": name, "private": Value::Null},
                "resources": {},
                "scope": "local",
            })
        }
        AuditScope::Full => {
            git(
                repo,
                &[
                    "fetch",
                    "--prune",
                    "--tags",
                    "origin",
                    "+refs/heads/*:refs/remotes/origin/*",
                    "+refs/pull/*/head:refs/repo-guard/pr/*",
                ],
            )?;
            github_surface(repo)?
        }
    };

    let chosen_profile = if current == "candidate" {
        Profile::Candidate
    } else if current == "private" || surface["repository"]["private"].as_bool() == Some(true) {
        Profile::Private
    } else {
        Profile::Candidate
    };
    enable(repo, chosen_profile, false)?;

    let mut config: Policy = scoped_policy(Some(repo), None)?;
    let name = surface["repository"]["full_name"]
        .as_str()
        .unwrap_or("")
        .to_string();
    if local_only {
        config.public_repository = Some(name.clone());
    }

    let mut output = check(repo, ScanMode::History, None, Some(&config))?;
    let mut approved: Vec<AuthorIdentity> = config
        .public_authors
        .iter()
        .filter_map(|pa| {
            Some(AuthorIdentity {
                name: pa.name.clone()?,
                email: pa.email.clone()?,
            })
        })
        .collect();
    let stored_approvals: BTreeMap<String, AuthorApprovalRecord> =
        load_json(&state_dir(repo)?.join("author-approvals.json"))?.unwrap_or_default();
    for rec in stored_approvals.values() {
        approved.push(rec.identity.clone());
    }

    let metadata = surface_text(&surface, &approved);
    output.extend(scanner(
        Some(repo),
        ScanMode::History,
        None,
        Some(metadata.as_bytes()),
        "GitHub metadata",
    )?);
    output.extend(privacy(&metadata, "GitHub metadata", &config)?);

    let resources = &surface["resources"];
    let mut archive_jobs: Vec<(String, String)> = Vec::new();
    if let Some(pages) = resources.get("actions/runs").and_then(|v| v.as_array()) {
        for page in pages {
            if let Some(runs) = page.get("workflow_runs").and_then(|v| v.as_array()) {
                for item in runs {
                    if let Some(id) = item.get("id") {
                        archive_jobs.push((
                            format!("repos/{name}/actions/runs/{id}/logs"),
                            format!("Actions run {id}"),
                        ));
                    }
                }
            }
        }
    }
    if let Some(pages) = resources
        .get("actions/artifacts")
        .and_then(|v| v.as_array())
    {
        for page in pages {
            if let Some(arts) = page.get("artifacts").and_then(|v| v.as_array()) {
                for item in arts {
                    if item.get("expired").and_then(|v| v.as_bool()) != Some(true)
                        && let Some(id) = item.get("id")
                    {
                        archive_jobs.push((
                            format!("repos/{name}/actions/artifacts/{id}/zip"),
                            format!("Actions artifact {id}"),
                        ));
                    }
                }
            }
        }
    }
    if !archive_jobs.is_empty() {
        let cfg_ref = &config;
        std::thread::scope(|s| -> Result<()> {
            let handles: Vec<_> = archive_jobs
                .iter()
                .map(|(ep, label)| {
                    s.spawn(move || -> Result<Vec<Finding>> {
                        let data = run(
                            &["gh".to_string(), "api".to_string(), ep.clone()],
                            Some(repo),
                            None,
                            &[0],
                            None,
                        )?
                        .stdout;
                        let text = archive_text(&data)?;
                        let mut f =
                            scanner(Some(repo), ScanMode::History, None, Some(&text), label)?;
                        f.extend(privacy(&String::from_utf8_lossy(&text), label, cfg_ref)?);
                        Ok(f)
                    })
                })
                .collect();
            for h in handles {
                output.extend(
                    h.join()
                        .map_err(|_| GuardError::new("Archive scan thread panicked."))??,
                );
            }
            Ok(())
        })?;
    }

    // Media review
    static MEDIA_RE: OnceLock<std::result::Result<Regex, String>> = OnceLock::new();
    let media_re = cached_regex(
        &MEDIA_RE,
        r"(?i)\.(?:png|jpe?g|gif|webp|pdf|zip|gz|mp4|wav)$",
    )?;
    let raw_media = git(
        repo,
        &[
            "log",
            "--all",
            "--full-history",
            "-m",
            "--diff-filter=AM",
            "--raw",
            "--no-abbrev",
            "--format=guard-commit:%H",
            "-z",
        ],
    )?;
    let mut binary_paths: Vec<Value> = Vec::new();
    let mut seen_media: HashSet<(String, String)> = HashSet::new();
    let mut tokens = raw_media.split(|&b| b == 0);
    let mut commit = String::new();
    while let Some(tok) = tokens.next() {
        let tok = strip_leading_newlines(tok);
        if tok.is_empty() {
            continue;
        }
        if let Some(rest) = tok.strip_prefix(b"guard-commit:") {
            commit = String::from_utf8_lossy(rest).to_string();
            continue;
        }
        if tok.starts_with(b":") {
            let line = String::from_utf8_lossy(tok);
            let fields: Vec<&str> = line.split_whitespace().collect();
            let path = String::from_utf8_lossy(tokens.next().unwrap_or(&[])).to_string();
            if fields.len() >= 4 && media_re.is_match(&path).unwrap_or(false) {
                let oid = fields[3].to_string();
                if seen_media.insert((oid.clone(), path.clone())) {
                    binary_paths.push(json!({"object": oid, "path": path, "commit": commit}));
                }
            }
        }
    }
    if !binary_paths.is_empty() {
        let approved_bins: BTreeMap<String, Value> =
            load_json(&state_dir(repo)?.join("binary-reviews.json"))?.unwrap_or_default();
        let mut oids = Vec::new();
        let mut oid_set = HashSet::new();
        for item in &binary_paths {
            let oid = item["object"].as_str().unwrap_or("").to_string();
            if oid_set.insert(oid.clone()) {
                oids.push(oid);
            }
        }
        let mut req = oids.join("\n");
        req.push('\n');
        let batch = run(
            &[
                "git".to_string(),
                "cat-file".to_string(),
                "--batch".to_string(),
            ],
            Some(repo),
            Some(req.as_bytes()),
            &[0],
            None,
        )?
        .stdout;
        let mut cursor = Cursor::new(batch);
        let mut digests: HashMap<String, String> = HashMap::new();
        for oid in &oids {
            let mut header_line = String::new();
            cursor.read_line(&mut header_line)?;
            let header: Vec<&str> = header_line.split_whitespace().collect();
            if header.len() != 3 || header[1] != "blob" {
                return Err(GuardError::new("Git did not return the media object."));
            }
            let size: usize = header[2].parse().unwrap_or(0);
            let mut content = vec![0u8; size];
            cursor
                .read_exact(&mut content)
                .map_err(|_| GuardError::new("Git did not return the complete media object."))?;
            let mut nl = [0u8; 1];
            cursor
                .read_exact(&mut nl)
                .map_err(|_| GuardError::new("Git did not return the complete media object."))?;
            if nl[0] != b'\n' {
                return Err(GuardError::new(
                    "Git did not return the complete media object.",
                ));
            }
            digests.insert(oid.clone(), sha256_hex(&content));
        }
        for item in &binary_paths {
            let oid = item["object"].as_str().unwrap_or("");
            if let Some(d) = digests.get(oid)
                && !approved_bins.contains_key(d)
            {
                output.push(Finding::new(
                    "media-review",
                    item["path"].as_str().unwrap_or(""),
                    0,
                    item["commit"].as_str().unwrap_or(""),
                ));
            }
        }
    }

    if let Some(pages) = resources.get("releases").and_then(|v| v.as_array()) {
        for page in pages {
            if let Some(rels) = page.as_array() {
                for rel in rels {
                    if let Some(assets) = rel.get("assets").and_then(|v| v.as_array()) {
                        for asset in assets {
                            output.push(Finding::new(
                                "release-asset-review",
                                format!("GitHub asset {}", asset["id"]),
                                0,
                                "",
                            ));
                        }
                    }
                }
            }
        }
    }

    if surface["repository"]["private"].as_bool() == Some(false)
        && !scanning_off(&surface["repository"]).is_empty()
    {
        output.push(Finding::new(
            "secret-scanning-off",
            "GitHub settings",
            0,
            "",
        ));
    }

    if let Some(desc) = surface["repository"]["description"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if desc.contains('\u{2014}') || desc.contains(" \u{2013} ") {
            output.push(
                Finding::new("github-description-em-dash", "GitHub description", 0, "")
                    .with_details(
                        Severity::Error,
                        "GitHub description contains an em-dash or spaced en-dash.",
                        Some(
                            "Replace the dash with a comma, colon, or short plain sentence."
                                .to_string(),
                        ),
                    ),
            );
        }
        let char_count = desc.chars().count();
        if char_count > MAX_GITHUB_DESCRIPTION_CHARS {
            output.push(
                Finding::new("github-description-length", "GitHub description", 0, "").with_details(
                    Severity::Error,
                    format!(
                        "GitHub description is {char_count} chars (max {MAX_GITHUB_DESCRIPTION_CHARS})."
                    ),
                    Some(
                        "Shorten the GitHub About description to one plain sentence (<= 100 chars)."
                            .to_string(),
                    ),
                ),
            );
        }
    }

    let files_raw = git(repo, &["ls-tree", "-r", "--name-only", "HEAD"])?;
    let files: Vec<String> = String::from_utf8_lossy(&files_raw)
        .lines()
        .map(|s| s.to_string())
        .collect();
    if !files
        .iter()
        .any(|f| !f.contains('/') && f.to_lowercase().starts_with("readme"))
    {
        output.push(Finding::new("missing-readme", "README.md", 0, ""));
    }
    static LICENSE_RE: OnceLock<std::result::Result<Regex, String>> = OnceLock::new();
    let license_re = cached_regex(&LICENSE_RE, r"(?i)^(?:LICEN[CS]E|COPYING)(?:\..*)?$")?;
    if !files
        .iter()
        .any(|f| license_re.is_match(f).unwrap_or(false))
    {
        output.push(Finding::new("missing-license", "LICENSE", 0, ""));
    }
    static CHECKLIST_RE: OnceLock<std::result::Result<Regex, String>> = OnceLock::new();
    let checklist_re = cached_regex(
        &CHECKLIST_RE,
        r"(?i)^#{1,6}\s+(?:testing|tests|validation|release checklist)\s*$",
    )?;
    let mut readmes: Vec<&String> = files
        .iter()
        .filter(|f| !f.contains('/') && f.to_lowercase().starts_with("readme"))
        .collect();
    readmes.sort();
    for readme in readmes {
        let text =
            String::from_utf8_lossy(&git(repo, &["show", &format!("HEAD:{readme}")])?).to_string();
        for (idx, line) in text.lines().enumerate() {
            if checklist_re.is_match(line).unwrap_or(false) {
                output.push(Finding::new("readme-checklist", readme, idx + 1, ""));
            }
        }
    }

    let head = String::from_utf8_lossy(&git(repo, &["rev-parse", "HEAD"])?)
        .trim()
        .to_string();
    let snap = snapshot(repo, &surface)?;
    let mut result = json!({
        "snapshot": snap,
        "head": head,
        "github": {
            "full_name": name,
            "private": surface["repository"]["private"],
            "description": surface["repository"].get("description").cloned().unwrap_or(Value::Null),
            "homepage": surface["repository"].get("homepage").cloned().unwrap_or(Value::Null),
            "topics": surface["repository"].get("topics").cloned().unwrap_or(Value::Null),
            "actions_enabled": surface.get("actions_permissions").and_then(|a| a.get("enabled")).cloned().unwrap_or(Value::Null),
        },
        "scope": scope.as_str(),
        "findings": output,
        "media_to_review": binary_paths,
        "configuration": configuration(repo)?,
        "manual_surfaces": MANUAL_SURFACES,
        "review_guide": skill_dir().join("references/release-review.md").to_string_lossy(),
        "policy_hash": policy_hash()?,
    });
    let state = ensure_state_dir(repo)?;
    save_json(&state.join("github-surface.json"), &surface)?;
    let report_path = write_report(repo, &result)?;
    result["report_path"] = Value::String(report_path);
    save_json(&state.join("audit.json"), &result)?;
    Ok(result)
}

pub fn review(repo: &Path, decision: ReviewDecision, report_path: &Path) -> Result<Value> {
    let state = state_dir(repo)?;
    let audit: Value = load_json(&state.join("audit.json"))?
        .ok_or_else(|| GuardError::new("Run prepare-public before recording a review."))?;
    require_clean(repo)?;
    let surface: Value = load_json(&state.join("github-surface.json"))?
        .ok_or_else(|| GuardError::new("Run prepare-public before recording a review."))?;
    if snapshot(repo, &surface)? != audit["snapshot"].as_str().unwrap_or("") {
        return Err(GuardError::new(
            "The audited revision or policy changed. Run prepare-public again.",
        ));
    }
    let report_text = fs::read_to_string(report_path)?;
    report::review_body(&report_text)?;
    let has_findings = audit["findings"]
        .as_array()
        .map(|a| !a.is_empty())
        .unwrap_or(false);
    if matches!(decision, ReviewDecision::Ready) && has_findings {
        return Err(GuardError::new(
            "Resolve all automated findings before marking the review ready.",
        ));
    }
    let state = ensure_state_dir(repo)?;
    let dest = state.join("review.html");
    fs::write(&dest, &report_text)?;
    let _ = fs::set_permissions(&dest, fs::Permissions::from_mode(0o600));
    let mut record = json!({
        "snapshot": audit["snapshot"],
        "decision": decision.as_str(),
        "scope": audit.get("scope").and_then(|v| v.as_str()).unwrap_or("full"),
        "report_sha256": sha256_hex(report_text.as_bytes()),
        "next_step": "Wait for the user's first-release decision.",
    });
    save_json(&state.join("review.json"), &record)?;
    let _ = fs::remove_file(state.join("review.md"));
    record["report_path"] = Value::String(write_report(repo, &audit)?);
    Ok(record)
}

pub fn approve_binary(repo: &Path, files: &[PathBuf], note: &str) -> Result<ApprovalKind> {
    let state_file = state_dir(repo)?.join("binary-reviews.json");
    let mut records: BTreeMap<String, Value> = load_json(&state_file)?.unwrap_or_default();
    let repo_canon = repo.canonicalize().unwrap_or_else(|_| repo.to_path_buf());
    for item in files {
        let rel = if item.is_absolute() {
            let resolved = item.canonicalize().unwrap_or_else(|_| item.clone());
            resolved
                .strip_prefix(&repo_canon)
                .map(|p| p.to_path_buf())
                .map_err(|_| GuardError::new("Binary file must be inside the repository."))?
        } else {
            item.clone()
        };
        let posix = rel.to_string_lossy().replace('\\', "/");
        let blob = git(repo, &["show", &format!(":{posix}")])?;
        records.insert(sha256_hex(&blob), json!({"path": posix, "note": note}));
    }
    save_json(
        &ensure_state_dir(repo)?.join("binary-reviews.json"),
        &records,
    )?;
    println!(
        "Recorded content review for {} exact staged file(s).",
        files.len()
    );
    Ok(ApprovalKind::BinaryReview)
}

pub fn approve_finding(repo: &Path, fingerprint: &str, note: &str) -> Result<ApprovalKind> {
    let state = state_dir(repo)?;
    let audit: Value = load_json(&state.join("audit.json"))?.unwrap_or_else(|| json!({}));
    let audit_findings: Vec<Finding> = audit
        .get("findings")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_default();
    let is_author = audit_findings.iter().any(|item| {
        item.fingerprint.as_deref() == Some(fingerprint)
            && item.rule == "private-name"
            && item.path == "Git author name"
    });
    if is_author {
        let default_opts = vec![
            "--all".to_string(),
            "--full-history".to_string(),
            "-m".to_string(),
        ];
        let (_, identities) =
            author_findings(repo, &default_opts, &scoped_policy(Some(repo), None)?)?;
        let Some(identity) = identities.get(fingerprint) else {
            return Err(GuardError::new(
                "Select a current author-name finding from the audit and give the review reason.",
            ));
        };
        if note.trim().is_empty() {
            return Err(GuardError::new(
                "Select a current author-name finding from the audit and give the review reason.",
            ));
        }
        let mut records: BTreeMap<String, Value> =
            load_json(&state.join("author-approvals.json"))?.unwrap_or_default();
        records.insert(
            fingerprint.to_string(),
            json!({"identity": identity, "note": note}),
        );
        save_json(
            &ensure_state_dir(repo)?.join("author-approvals.json"),
            &records,
        )?;
        println!(
            "Recorded approval for this exact Git author name and email. Run the audit again."
        );
        return Ok(ApprovalKind::AuthorApproval);
    }

    let mut findings = check(repo, ScanMode::Staged, None, None)?;
    findings.extend(audit_findings);
    let item = findings
        .into_iter()
        .find(|f| f.fingerprint.as_deref() == Some(fingerprint));
    let Some(item) = item else {
        return Err(GuardError::new(
            "Select a scanner fingerprint from check --json or the current audit and give the review reason.",
        ));
    };
    if note.trim().is_empty() {
        return Err(GuardError::new(
            "Select a scanner fingerprint from check --json or the current audit and give the review reason.",
        ));
    }
    let mut records: BTreeMap<String, Value> =
        load_json(&state.join("scanner-exceptions.json"))?.unwrap_or_default();
    records.insert(
        fingerprint.to_string(),
        json!({"rule": item.rule, "path": item.path, "note": note}),
    );
    save_json(
        &ensure_state_dir(repo)?.join("scanner-exceptions.json"),
        &records,
    )?;
    println!("Recorded an exception for that exact value, rule and source. Run the audit again.");
    Ok(ApprovalKind::ScannerException)
}

pub fn publish(
    repo: &Path,
    confirm: Option<&str>,
    promote: bool,
    archive: Option<&Path>,
) -> Result<()> {
    let confirm = confirm.filter(|s| !s.is_empty()).ok_or_else(|| {
        GuardError::new("Use --confirm OWNER/REPO only when the user requests this public release.")
    })?;
    let promote_plan = if promote {
        Some(resolve_promote_plan(repo, archive)?)
    } else {
        None
    };
    let state = state_dir(repo)?;
    let recorded: Value = load_json(&state.join("review.json"))?.unwrap_or_else(|| json!({}));
    if recorded["decision"].as_str() != Some("ready") {
        return Err(GuardError::new(
            "A ready code review is required before public release.",
        ));
    }
    if recorded["scope"].as_str() == Some("local") {
        return Err(GuardError::new(
            "A full GitHub audit and ready review are required before public release.",
        ));
    }
    require_clean(repo)?;
    let current = prepare(repo, false, None)?;
    if !current["github"]["full_name"]
        .as_str()
        .unwrap_or("")
        .eq_ignore_ascii_case(confirm)
    {
        return Err(GuardError::new("The confirmation does not match origin."));
    }
    let has_findings = current["findings"]
        .as_array()
        .map(|a| !a.is_empty())
        .unwrap_or(false);
    if has_findings || current["snapshot"] != recorded["snapshot"] {
        return Err(GuardError::new(
            "The audit changed. Resolve findings and record a new code review.",
        ));
    }
    let report_file = state.join("review.html");
    if !report_file.is_file()
        || sha256_hex(&fs::read(&report_file)?) != recorded["report_sha256"].as_str().unwrap_or("")
    {
        return Err(GuardError::new(
            "The recorded code review changed or is missing.",
        ));
    }
    let repo_info = gh_json(repo, &format!("repos/{confirm}"), false)?;
    let branch = repo_info["default_branch"]
        .as_str()
        .ok_or_else(|| GuardError::new("Default branch missing from GitHub response."))?;
    let local = String::from_utf8_lossy(&git(repo, &["rev-parse", "HEAD"])?)
        .trim()
        .to_string();
    let remote = String::from_utf8_lossy(&git(
        repo,
        &["rev-parse", &format!("refs/remotes/origin/{branch}")],
    )?)
    .trim()
    .to_string();
    if local != remote {
        return Err(GuardError::new(
            "The reviewed HEAD must match the pushed default branch.",
        ));
    }
    run(
        &[
            "gh".to_string(),
            "api".to_string(),
            "--method".to_string(),
            "PATCH".to_string(),
            format!("repos/{confirm}"),
            "-f".to_string(),
            "visibility=public".to_string(),
        ],
        Some(repo),
        None,
        &[0],
        None,
    )?;
    let actual = gh_json(repo, &format!("repos/{confirm}"), false)?;
    if actual["private"].as_bool() != Some(false) {
        return Err(GuardError::new("GitHub did not confirm public visibility."));
    }
    let payload = serde_json::to_vec(&json!({
        "security_and_analysis": {
            "secret_scanning": {"status": "enabled"},
            "secret_scanning_push_protection": {"status": "enabled"},
        }
    }))?;
    let missing = match run(
        &[
            "gh".to_string(),
            "api".to_string(),
            "--method".to_string(),
            "PATCH".to_string(),
            format!("repos/{confirm}"),
            "--input".to_string(),
            "-".to_string(),
        ],
        Some(repo),
        Some(&payload),
        &[0],
        None,
    )
    .and_then(|_| gh_json(repo, &format!("repos/{confirm}"), false))
    {
        Ok(after) => scanning_off(&after),
        Err(_) => vec!["secret_scanning", "secret_scanning_push_protection"],
    };
    if !missing.is_empty() {
        let _ = run(
            &[
                "gh".to_string(),
                "api".to_string(),
                "--method".to_string(),
                "PATCH".to_string(),
                format!("repos/{confirm}"),
                "-f".to_string(),
                "visibility=private".to_string(),
            ],
            Some(repo),
            None,
            &[0],
            None,
        );
        return Err(GuardError::new(format!(
            "GitHub did not confirm {}. The repository is private again.",
            missing.join(", ")
        )));
    }
    enable(repo, Profile::Candidate, false)?;
    println!("Public: https://github.com/{confirm} (secret scanning and push protection on)");
    if let Some((orig_repo, archive_dest)) = promote_plan {
        promote_checkout(repo, &orig_repo, &archive_dest)?;
    }
    Ok(())
}

fn resolve_promote_plan(repo: &Path, archive: Option<&Path>) -> Result<(PathBuf, PathBuf)> {
    let canon = repo.canonicalize().unwrap_or_else(|_| repo.to_path_buf());
    let worktrees_dir = canon.parent().ok_or_else(|| {
        GuardError::new("--promote requires a clean checkout inside <repo>/.worktrees/<name>.")
    })?;
    if worktrees_dir.file_name().and_then(|n| n.to_str()) != Some(".worktrees") {
        return Err(GuardError::new(
            "--promote requires a clean checkout inside <repo>/.worktrees/<name>.",
        ));
    }
    let orig_repo = worktrees_dir
        .parent()
        .ok_or_else(|| GuardError::new("Cannot resolve original repository above .worktrees."))?;
    if !orig_repo.is_dir() {
        return Err(GuardError::new(
            "Original repository above .worktrees does not exist.",
        ));
    }
    let orig_name = orig_repo
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| GuardError::new("Cannot determine original repository directory name."))?;
    let archive_dest = match archive {
        Some(path) if path.is_absolute() => path.to_path_buf(),
        Some(path) => env::current_dir()?.join(path),
        None => orig_repo
            .parent()
            .ok_or_else(|| GuardError::new("Cannot determine parent directory for archive."))?
            .join("_archive")
            .join(format!("{orig_name}-private-history")),
    };
    if archive_dest.exists() || archive_dest.symlink_metadata().is_ok() {
        return Err(GuardError::new(format!(
            "Archive destination already exists: {}",
            archive_dest.display()
        )));
    }
    Ok((orig_repo.to_path_buf(), archive_dest))
}

fn promote_checkout(repo: &Path, orig_repo: &Path, archive_dest: &Path) -> Result<()> {
    let canon = repo.canonicalize().unwrap_or_else(|_| repo.to_path_buf());
    let old_state = state_dir(&canon)?;
    let orig_parent = orig_repo
        .parent()
        .ok_or_else(|| GuardError::new("Cannot determine parent directory for promotion."))?;
    let orig_name = orig_repo
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("repo");
    let staging = orig_parent.join(format!(".{orig_name}-promote-{}", std::process::id()));
    if staging.exists() {
        return Err(GuardError::new(format!(
            "Temporary staging path already exists: {}",
            staging.display()
        )));
    }
    if let Some(archive_parent) = archive_dest.parent() {
        fs::create_dir_all(archive_parent)?;
    }

    fs::rename(&canon, &staging)?;
    if let Err(err) = fs::rename(orig_repo, archive_dest) {
        let _ = fs::rename(&staging, &canon);
        return Err(GuardError::new(format!(
            "Failed to archive previous checkout: {err}"
        )));
    }
    if let Err(err) = fs::rename(&staging, orig_repo) {
        let _ = fs::rename(archive_dest, orig_repo);
        let _ = fs::rename(&staging, &canon);
        return Err(GuardError::new(format!(
            "Failed to move promoted checkout into place: {err}"
        )));
    }

    let mut new_state_opt: Option<PathBuf> = None;
    for file in [
        "binary-reviews.json",
        "scanner-exceptions.json",
        "author-approvals.json",
        "clean-source.json",
    ] {
        let src = old_state.join(file);
        if src.is_file() {
            let new_state = match new_state_opt {
                Some(ref dir) => dir,
                None => new_state_opt.insert(ensure_state_dir(orig_repo)?),
            };
            let dst = new_state.join(file);
            fs::copy(&src, &dst)?;
            let _ = fs::set_permissions(&dst, fs::Permissions::from_mode(0o600));
        }
    }

    enable(orig_repo, Profile::Candidate, false)?;
    track_default_branch(orig_repo);
    carry_land_state(archive_dest, orig_repo)?;
    if orig_repo.join(".land").is_dir() {
        let mut land_env: BTreeMap<String, String> = env::vars().collect();
        land_env.insert("GIT_TERMINAL_PROMPT".to_string(), "0".to_string());
        let _ = run(
            &[
                "land".to_string(),
                "init".to_string(),
                "--repo".to_string(),
                orig_repo.to_string_lossy().to_string(),
                "--no-gate-init".to_string(),
            ],
            Some(orig_repo),
            None,
            &[0],
            Some(&land_env),
        );
    }
    let _ = prepare(orig_repo, false, None)?;
    println!(
        "Promoted: {} (archived previous checkout at {})",
        orig_repo.display(),
        archive_dest.display()
    );
    Ok(())
}

/// Move the land queue state from the archived checkout into the promoted one.
///
/// After the swap, `.land` (queue database, signing key, config) is still in the archive.
/// Without it the repository silently leaves its merge queue. The mirror holds the old
/// private history and the lock belongs to the old path, so both are dropped; `land init`
/// rebuilds them.
fn carry_land_state(archive: &Path, promoted: &Path) -> Result<()> {
    let old = archive.join(".land");
    let new = promoted.join(".land");
    if !old.is_dir() || new.exists() {
        return Ok(());
    }
    fs::rename(&old, &new)?;
    for stale in ["mirror.git", "worktrees", "daemon.lock"] {
        let path = new.join(stale);
        if path.is_dir() {
            fs::remove_dir_all(&path)?;
        } else if path.exists() {
            fs::remove_file(&path)?;
        }
    }
    // Queue state is local; keep it out of Git and out of the pending-work check.
    // `check-ignore` exits 0 when ignored and 1 when not; only 0 is accepted here.
    let ignored = git_allowed(promoted, &["check-ignore", "-q", ".land/queue.db"], &[0]).is_ok();
    if !ignored {
        let rel = git_allowed(promoted, &["rev-parse", "--git-path", "info/exclude"], &[0])?;
        let exclude = promoted.join(String::from_utf8_lossy(&rel).trim());
        if let Some(parent) = exclude.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut text = fs::read_to_string(&exclude).unwrap_or_default();
        if !text.is_empty() && !text.ends_with('\n') {
            text.push('\n');
        }
        text.push_str("/.land/\n");
        fs::write(&exclude, text)?;
    }
    Ok(())
}

/// A clean-history checkout starts with no upstream; point the current branch at origin.
fn track_default_branch(repo: &Path) {
    let mut git_env: BTreeMap<String, String> = env::vars().collect();
    git_env.insert("GIT_TERMINAL_PROMPT".to_string(), "0".to_string());
    let quiet = |args: &[&str]| {
        let mut full = Vec::with_capacity(args.len() + 1);
        full.push("git".to_string());
        full.extend(args.iter().map(|s| (*s).to_string()));
        run(&full, Some(repo), None, &[0, 1, 128], Some(&git_env))
            .map(|o| o.stdout)
            .unwrap_or_default()
    };
    let _ = quiet(&["fetch", "--quiet", "origin"]);
    let head = quiet(&["symbolic-ref", "--quiet", "--short", "HEAD"]);
    let branch = String::from_utf8_lossy(&head).trim().to_string();
    if !branch.is_empty() {
        let _ = quiet(&[
            "branch",
            "--set-upstream-to",
            &format!("origin/{branch}"),
            &branch,
        ]);
    }
}

pub fn status(repo: &Path) -> Result<Value> {
    let state = state_dir(repo)?;
    let mut hooks = serde_json::Map::new();
    for event in HookEvent::ALL {
        let ev = event.as_str();
        let raw = git_allowed(repo, &["hook", "list", ev], &[0, 1])?;
        hooks.insert(
            ev.to_string(),
            Value::String(String::from_utf8_lossy(&raw).trim().to_string()),
        );
    }
    let cfg = scoped_policy(Some(repo), None)?;
    Ok(json!({
        "profile": repo_profile(repo)?.as_str(),
        "public_repository": cfg.public_repository,
        "audit": load_json::<Value>(&state.join("audit.json"))?,
        "review": load_json::<Value>(&state.join("review.json"))?,
        "hooks": Value::Object(hooks),
    }))
}

pub fn file_history(
    repo: &Path,
    revision: &str,
    upstream: &str,
    paths: &[String],
) -> Result<(Value, bool)> {
    let mut git_env: BTreeMap<String, String> = env::vars().collect();
    git_env.insert("GIT_NO_LAZY_FETCH".to_string(), "1".to_string());
    git_env.insert("GIT_OPTIONAL_LOCKS".to_string(), "0".to_string());

    let read = |args: &[&str], allowed: &[i32]| -> Result<Vec<u8>> {
        let mut full = vec![
            "git".to_string(),
            "--no-replace-objects".to_string(),
            "--literal-pathspecs".to_string(),
        ];
        full.extend(args.iter().map(|s| (*s).to_string()));
        Ok(run(&full, Some(repo), None, allowed, Some(&git_env))?.stdout)
    };

    let mut rev_val = Value::Null;
    let mut up_val = Value::Null;
    let mut source_sha = String::new();
    let mut upstream_sha = String::new();
    let mut incomplete = false;
    let mut upstream_objects: HashSet<String> = HashSet::new();

    match (
        read(
            &[
                "rev-parse",
                "--verify",
                "--end-of-options",
                &format!("{revision}^{{commit}}"),
            ],
            &[0],
        ),
        read(
            &[
                "rev-parse",
                "--verify",
                "--end-of-options",
                &format!("{upstream}^{{commit}}"),
            ],
            &[0],
        ),
    ) {
        (Ok(s_bytes), Ok(u_bytes)) => {
            source_sha = String::from_utf8_lossy(&s_bytes).trim().to_string();
            upstream_sha = String::from_utf8_lossy(&u_bytes).trim().to_string();
            rev_val = Value::String(source_sha.clone());
            up_val = Value::String(upstream_sha.clone());
            let grafts_raw =
                read(&["rev-parse", "--git-path", "info/grafts"], &[0]).unwrap_or_default();
            let grafts_p = PathBuf::from(String::from_utf8_lossy(&grafts_raw).trim());
            let grafts = if grafts_p.is_absolute() {
                grafts_p
            } else {
                repo.join(grafts_p)
            };
            let is_shallow = String::from_utf8_lossy(
                &read(&["rev-parse", "--is-shallow-repository"], &[0]).unwrap_or_default(),
            )
            .trim()
                == "true";
            let has_replace =
                !String::from_utf8_lossy(&read(&["replace", "--list"], &[0]).unwrap_or_default())
                    .trim()
                    .is_empty();
            let has_merge_base = !String::from_utf8_lossy(
                &read(&["merge-base", &source_sha, &upstream_sha], &[0, 1]).unwrap_or_default(),
            )
            .trim()
            .is_empty();
            if is_shallow || has_replace || grafts.exists() || !has_merge_base {
                incomplete = true;
            } else if let Ok(objs) = read(
                &["rev-list", "--objects", "--no-object-names", &upstream_sha],
                &[0],
            ) {
                for line in String::from_utf8_lossy(&objs).lines() {
                    upstream_objects.insert(line.to_string());
                }
            } else {
                incomplete = true;
            }
        }
        _ => {
            incomplete = true;
        }
    }

    let mut files_out = Vec::new();
    let mut any_unknown = false;
    for path in paths {
        let p = Path::new(path);
        if path.is_empty()
            || p.is_absolute()
            || p.components().any(|c| matches!(c, Component::ParentDir))
        {
            return Err(GuardError::new(
                "Use repository-relative file paths without parent traversal.",
            ));
        }
        let mut status = HistoryStatus::Unknown;
        let mut trail: Vec<Value> = Vec::new();
        let mut first_addition = Value::Null;
        let mut first_in_up = Value::Null;
        let mut blob_in_up = Value::Null;
        let mut reason: Option<&str> = None;

        if incomplete {
            reason = Some("Missing refs, shallow, replaced, grafted, or unrelated history.");
        } else if read(&["cat-file", "-e", &format!("{source_sha}:{path}")], &[0]).is_err() {
            reason = Some("The file or required history objects are unavailable.");
        } else if let Ok(log_raw) = read(
            &[
                "log",
                "--follow",
                "--format=commit:%H",
                "--name-status",
                "-z",
                &source_sha,
                "--",
                path,
            ],
            &[0],
        ) {
            let mut tokens = log_raw.split(|&b| b == 0);
            let mut commit = String::new();
            let mut parse_err = false;
            while let Some(tok) = tokens.next() {
                let tok = strip_leading_newlines(tok);
                if tok.is_empty() {
                    continue;
                }
                if let Some(rest) = tok.strip_prefix(b"commit:") {
                    commit = String::from_utf8_lossy(rest).to_string();
                    continue;
                }
                let st = String::from_utf8_lossy(tok).to_string();
                let Some(old_b) = tokens.next() else {
                    parse_err = true;
                    break;
                };
                let old_path = String::from_utf8_lossy(old_b).to_string();
                let new_path = if st.starts_with('R') || st.starts_with('C') {
                    let Some(new_b) = tokens.next() else {
                        parse_err = true;
                        break;
                    };
                    String::from_utf8_lossy(new_b).to_string()
                } else {
                    old_path.clone()
                };
                trail.push(json!({
                    "commit": commit,
                    "status": st,
                    "path": new_path,
                    "previous_path": old_path,
                }));
            }
            if parse_err {
                reason = Some("The file or required history objects are unavailable.");
            } else {
                let additions: Vec<&Value> = trail
                    .iter()
                    .filter(|e| e["status"].as_str() == Some("A"))
                    .collect();
                if additions.len() != 1 {
                    reason =
                        Some("No single recorded first addition. Review the history manually.");
                } else {
                    let add_commit = additions[0]["commit"].as_str().unwrap_or("");
                    let add_path = additions[0]["path"].as_str().unwrap_or("");
                    first_addition = json!({"commit": add_commit, "path": add_path});
                    let parents_ok = read(&["rev-list", "--parents", "-n", "1", add_commit], &[0])
                        .map(|b| String::from_utf8_lossy(&b).split_whitespace().count() >= 2)
                        .unwrap_or(false);
                    if !parents_ok {
                        reason = Some(
                            "The first recorded addition is a root commit; earlier origin is unknown.",
                        );
                    } else if let Ok(blob_b) = read(
                        &["rev-parse", "--verify", &format!("{add_commit}:{add_path}")],
                        &[0],
                    ) {
                        let blob = String::from_utf8_lossy(&blob_b).trim().to_string();
                        let anc = run(
                            &[
                                "git".to_string(),
                                "--no-replace-objects".to_string(),
                                "merge-base".to_string(),
                                "--is-ancestor".to_string(),
                                add_commit.to_string(),
                                upstream_sha.clone(),
                            ],
                            Some(repo),
                            None,
                            &[0, 1],
                            Some(&git_env),
                        )
                        .map(|o| o.status.code() == Some(0))
                        .unwrap_or(false);
                        first_in_up = Value::Bool(anc);
                        blob_in_up = Value::Bool(upstream_objects.contains(&blob));
                        status = HistoryStatus::Recorded;
                    } else {
                        reason = Some("The file or required history objects are unavailable.");
                    }
                }
            }
        } else {
            reason = Some("The file or required history objects are unavailable.");
        }

        if matches!(status, HistoryStatus::Unknown) {
            any_unknown = true;
        }
        let mut obj = json!({
            "path": path,
            "history_status": status,
            "trail": trail,
            "first_addition": first_addition,
            "first_addition_in_upstream_history": first_in_up,
            "first_blob_in_upstream_history": blob_in_up,
        });
        if let Some(r) = reason {
            obj["reason"] = Value::String(r.to_string());
        }
        files_out.push(obj);
    }

    let result = json!({
        "revision": rev_val,
        "upstream_revision": up_val,
        "files": files_out,
        "limits": "Git additions and blob matches do not prove authorship, independent invention, license obligations, or runtime dependencies. Review copied or modified content separately.",
    });
    Ok((result, any_unknown))
}
