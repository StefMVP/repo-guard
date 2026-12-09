use crate::policy::{
    MAX_STAGED_BYTES, Policy, PrivacyScanner, privacy, privacy_history, root_ignored_local,
    scoped_policy, sensitive_name,
};
use crate::process::{approvals_dir, cached_regex, git, load_json, repo_profile, run, sha256_hex};
use crate::scanner::{binary, scanner};
use crate::types::{Finding, GuardError, HookEvent, Profile, Result, ScanMode};
use fancy_regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::{BufRead, Cursor, Read};
use std::path::Path;
use std::sync::OnceLock;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorIdentity {
    pub email: String,
    pub name: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AuthorApprovalRecord {
    pub identity: AuthorIdentity,
    #[allow(dead_code)]
    pub note: Option<String>,
}

pub fn binary_approved(repo: &Path, blob_sha256: &str) -> Result<bool> {
    let map: BTreeMap<String, serde_json::Value> =
        load_json(&approvals_dir(repo)?.join("binary-reviews.json"))?.unwrap_or_default();
    Ok(map.contains_key(blob_sha256))
}

pub fn staged_blobs(repo: &Path, names: &[String]) -> Result<Vec<(String, Vec<u8>)>> {
    if names.is_empty() {
        return Ok(Vec::new());
    }
    let mut args = vec!["--literal-pathspecs", "ls-files", "--stage", "-z", "--"];
    for n in names {
        args.push(n.as_str());
    }
    let index = git(repo, &args)?;
    let mut objects: HashMap<String, String> = HashMap::new();
    for entry in index.split(|&b| b == 0) {
        if entry.is_empty() {
            continue;
        }
        let tab = entry
            .iter()
            .position(|&b| b == b'\t')
            .ok_or_else(|| GuardError::new("Malformed git ls-files entry."))?;
        let meta = String::from_utf8_lossy(&entry[..tab]);
        let name = String::from_utf8_lossy(&entry[tab + 1..]).to_string();
        let parts: Vec<&str> = meta.split_whitespace().collect();
        if parts.len() < 3 {
            return Err(GuardError::new("Malformed git ls-files metadata."));
        }
        if parts[2] != "0" {
            return Err(GuardError::new("Resolve index conflicts before the scan."));
        }
        objects.insert(name, parts[1].to_string());
    }
    let mut request = String::new();
    for name in names {
        let oid = objects
            .get(name)
            .ok_or_else(|| GuardError::new("Staged file missing from index."))?;
        request.push_str(oid);
        request.push('\n');
    }
    let data = run(
        &[
            "git".to_string(),
            "cat-file".to_string(),
            "--batch".to_string(),
        ],
        Some(repo),
        Some(request.as_bytes()),
        &[0],
        None,
    )?
    .stdout;
    let mut cursor = Cursor::new(data);
    let mut output = Vec::with_capacity(names.len());
    for name in names {
        let mut header_line = String::new();
        cursor.read_line(&mut header_line)?;
        let header: Vec<&str> = header_line.split_whitespace().collect();
        if header.len() != 3 || header[1] != "blob" {
            return Err(GuardError::new(
                "A changed non-file Git entry needs a separate review.",
            ));
        }
        let size: usize = header[2]
            .parse()
            .map_err(|_| GuardError::new("Invalid blob size from git cat-file."))?;
        let mut content = vec![0u8; size];
        cursor
            .read_exact(&mut content)
            .map_err(|_| GuardError::new("Git did not return the complete staged file."))?;
        let mut nl = [0u8; 1];
        cursor
            .read_exact(&mut nl)
            .map_err(|_| GuardError::new("Git did not return the complete staged file."))?;
        if nl[0] != b'\n' {
            return Err(GuardError::new(
                "Git did not return the complete staged file.",
            ));
        }
        output.push((name.clone(), content));
    }
    Ok(output)
}

pub fn tag_metadata(repo: &Path, start_oid: &str) -> Result<Vec<u8>> {
    static HEX_RE: OnceLock<std::result::Result<Regex, String>> = OnceLock::new();
    let mut oid = start_oid.to_string();
    let mut output: Vec<Vec<u8>> = Vec::new();
    let hex_re = cached_regex(&HEX_RE, r"^[0-9a-f]{40}$|^[0-9a-f]{64}$")?;
    loop {
        let kind = git(repo, &["cat-file", "-t", &oid])?;
        if String::from_utf8_lossy(&kind).trim() != "tag" {
            break;
        }
        let value = git(repo, &["cat-file", "tag", &oid])?;
        let first_line = value.split(|&b| b == b'\n').next().unwrap_or(&[]);
        let next_oid = String::from_utf8_lossy(first_line)
            .strip_prefix("object ")
            .unwrap_or("")
            .trim()
            .to_string();
        if !hex_re.is_match(&next_oid).unwrap_or(false) {
            return Err(GuardError::new("A tag has an invalid target object."));
        }
        output.push(value);
        oid = next_oid;
    }
    Ok(output.join(&b'\n'))
}

pub fn author_findings(
    repo: &Path,
    options: &[String],
    config: &Policy,
) -> Result<(Vec<Finding>, HashMap<String, AuthorIdentity>)> {
    let mut args = vec!["log".to_string()];
    args.extend(options.iter().cloned());
    args.push("-z".to_string());
    args.push("--format=%H%x00%an%x00%ae".to_string());
    args.push("--no-ext-diff".to_string());
    let str_args: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    let raw = git(repo, &str_args)?;
    let decoded = String::from_utf8(raw)
        .map_err(|_| GuardError::new("Cannot decode Git author fields exactly."))?;
    let fields: Vec<&str> = decoded.split('\0').collect();
    if fields.last() != Some(&"") || !(fields.len() - 1).is_multiple_of(3) {
        return Err(GuardError::new("Cannot read Git author fields completely."));
    }
    let approvals: BTreeMap<String, AuthorApprovalRecord> =
        load_json(&approvals_dir(repo)?.join("author-approvals.json"))?.unwrap_or_default();
    let scanner = PrivacyScanner::compile(config)?;
    let mut output = Vec::new();
    let mut identities = HashMap::new();
    let mut offset = 0;
    while offset + 2 < fields.len() - 1 {
        let commit = fields[offset];
        let name = fields[offset + 1];
        let email = fields[offset + 2];
        let identity = AuthorIdentity {
            email: email.to_string(),
            name: name.to_string(),
        };
        // Match Python json.dumps(identity, sort_keys=True): {"email": "...", "name": "..."}
        let canonical = format!(
            "{{\"email\": {}, \"name\": {}}}",
            serde_json::to_string(&identity.email)?,
            serde_json::to_string(&identity.name)?
        );
        let mut fp_bytes = b"Git author name\0".to_vec();
        fp_bytes.extend_from_slice(canonical.as_bytes());
        let fingerprint = sha256_hex(&fp_bytes);

        let is_configured = config
            .public_authors
            .iter()
            .any(|pa| pa.name.as_deref() == Some(name) && pa.email.as_deref() == Some(email));
        let is_approved = approvals
            .get(&fingerprint)
            .map(|rec| rec.identity == identity)
            .unwrap_or(false);

        for mut item in scanner.scan(name, "Git author name") {
            if item.rule == "private-name" {
                if is_configured || is_approved {
                    continue;
                }
                item.fingerprint = Some(fingerprint.clone());
                identities.insert(fingerprint.clone(), identity.clone());
            }
            item.commit = commit.to_string();
            output.push(item);
        }
        for mut item in scanner.scan(email, "Git author email") {
            item.commit = commit.to_string();
            output.push(item);
        }
        offset += 3;
    }
    Ok((output, identities))
}

pub fn staged_large_files(repo: &Path, names: &[String]) -> Result<Vec<Finding>> {
    if names.is_empty() {
        return Ok(Vec::new());
    }
    let mut args = vec!["--literal-pathspecs", "ls-files", "--stage", "-z", "--"];
    for n in names {
        args.push(n.as_str());
    }
    let index = git(repo, &args)?;
    let mut objects: HashMap<String, String> = HashMap::new();
    for entry in index.split(|&b| b == 0) {
        if entry.is_empty() {
            continue;
        }
        let tab = entry
            .iter()
            .position(|&b| b == b'\t')
            .ok_or_else(|| GuardError::new("Malformed git ls-files entry."))?;
        let meta = String::from_utf8_lossy(&entry[..tab]);
        let name = String::from_utf8_lossy(&entry[tab + 1..]).to_string();
        let parts: Vec<&str> = meta.split_whitespace().collect();
        if parts.len() < 3 || parts[2] != "0" {
            return Err(GuardError::new("Resolve index conflicts before the scan."));
        }
        objects.insert(name, parts[1].to_string());
    }
    let mut request = String::new();
    for name in names {
        if let Some(oid) = objects.get(name) {
            request.push_str(oid);
            request.push('\n');
        }
    }
    let meta = run(
        &[
            "git".to_string(),
            "cat-file".to_string(),
            "--batch-check=%(objecttype) %(objectsize)".to_string(),
        ],
        Some(repo),
        Some(request.as_bytes()),
        &[0],
        None,
    )?
    .stdout;
    let meta_str = String::from_utf8_lossy(&meta);
    let mut output = Vec::new();
    for (name, line) in names.iter().zip(meta_str.lines()) {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() == 2
            && parts[0] == "blob"
            && let Ok(size) = parts[1].parse::<usize>()
            && size > MAX_STAGED_BYTES
        {
            let oid = &objects[name];
            let blob = git(repo, &["cat-file", "blob", oid])?;
            let digest = sha256_hex(&blob);
            if !binary_approved(repo, &digest)? {
                output.push(Finding::new("large-file", name, 0, ""));
            }
        }
    }
    Ok(output)
}

pub fn metadata_sources(mut findings: Vec<Finding>, text: &str) -> Vec<Finding> {
    static GUARD_COMMIT_RE: OnceLock<Option<Regex>> = OnceLock::new();
    let guard_commit_re = GUARD_COMMIT_RE
        .get_or_init(|| Regex::new(r"^guard-commit:([0-9a-f]{40,64})$").ok())
        .as_ref();
    let mut sources: Vec<(String, usize)> = Vec::new();
    let mut commit = String::new();
    let mut start = 0usize;
    for (idx, line) in text.lines().enumerate() {
        let number = idx + 1;
        if line.starts_with("guard-commit:")
            && let Some(re) = guard_commit_re
            && let Ok(Some(caps)) = re.captures(line)
            && let Some(m) = caps.get(1)
        {
            commit = m.as_str().to_string();
            start = number;
        }
        sources.push((commit.clone(), number - start));
    }
    for item in &mut findings {
        if item.line > 0 && item.line <= sources.len() {
            let (ref c, l) = sources[item.line - 1];
            item.commit = c.clone();
            item.line = l;
            if item.path == "commit metadata" && item.commit.is_empty() {
                item.path = "ref and tag metadata".to_string();
            }
        }
    }
    findings
}

pub fn deduplicate_findings(findings: Vec<Finding>) -> Vec<Finding> {
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(findings.len());
    for item in findings {
        let key = (
            item.rule.clone(),
            item.path.clone(),
            item.line,
            item.commit.clone(),
            item.fingerprint.clone(),
        );
        if seen.insert(key) {
            out.push(item);
        }
    }
    out
}

pub fn check(
    repo: &Path,
    mode: ScanMode,
    revisions: Option<&[String]>,
    config_override: Option<&Policy>,
) -> Result<Vec<Finding>> {
    let profile = repo_profile(repo)?;
    let public = profile.is_candidate();
    let owned_cfg;
    let config = match config_override {
        Some(c) => c,
        None => {
            owned_cfg = scoped_policy(Some(repo), None)?;
            &owned_cfg
        }
    };
    let ignored_dirs = root_ignored_local(repo);
    let mut output = Vec::new();

    match mode {
        ScanMode::Staged => {
            let raw_names = git(
                repo,
                &[
                    "diff",
                    "--cached",
                    "--name-only",
                    "--diff-filter=ACMRT",
                    "-z",
                ],
            )?;
            let names: Vec<String> = raw_names
                .split(|&b| b == 0)
                .filter(|b| !b.is_empty())
                .map(|b| String::from_utf8_lossy(b).to_string())
                .collect();
            if names.is_empty() {
                binary()?;
                return Ok(Vec::new());
            }
            output.extend(scanner(
                Some(repo),
                ScanMode::Staged,
                revisions,
                None,
                "metadata",
            )?);
            let contents = if public {
                staged_blobs(repo, &names)?
            } else {
                output.extend(staged_large_files(repo, &names)?);
                names.iter().map(|n| (n.clone(), Vec::new())).collect()
            };
            let priv_scanner = if public {
                Some(PrivacyScanner::compile(config)?)
            } else {
                None
            };
            for (name, content) in contents {
                if sensitive_name(&name, &ignored_dirs) {
                    output.push(Finding::new("sensitive-filename", &name, 0, ""));
                }
                if let Some(ref ps) = priv_scanner {
                    output.extend(ps.scan(&name, "staged path"));
                    let blob = sha256_hex(&content);
                    if content.contains(&0) {
                        if !binary_approved(repo, &blob)? {
                            output.push(Finding::new("binary-review", &name, 0, ""));
                        }
                    } else {
                        if content.len() > MAX_STAGED_BYTES && !binary_approved(repo, &blob)? {
                            output.push(Finding::new("large-file", &name, 0, ""));
                        }
                        output.extend(ps.scan(&String::from_utf8_lossy(&content), &name));
                    }
                }
            }
        }
        ScanMode::Tracked => {
            binary()?;
            let raw_names = git(repo, &["ls-files", "-z"])?;
            let names: Vec<String> = raw_names
                .split(|&b| b == 0)
                .filter(|b| !b.is_empty())
                .map(|b| String::from_utf8_lossy(b).to_string())
                .collect();
            if names.is_empty() {
                return Ok(Vec::new());
            }
            let priv_scanner = if public {
                Some(PrivacyScanner::compile(config)?)
            } else {
                None
            };
            let mut text_items: Vec<(String, Vec<u8>)> = Vec::new();
            for name in &names {
                if sensitive_name(name, &ignored_dirs) {
                    output.push(Finding::new("sensitive-filename", name, 0, ""));
                }
                let full_path = repo.join(name);
                let content = if full_path.is_file() {
                    fs::read(&full_path)?
                } else {
                    git(repo, &["show", &format!(":{name}")])?
                };
                let blob = sha256_hex(&content);
                if content.contains(&0) {
                    if public && !binary_approved(repo, &blob)? {
                        output.push(Finding::new("binary-review", name, 0, ""));
                    } else if !public
                        && content.len() > MAX_STAGED_BYTES
                        && !binary_approved(repo, &blob)?
                    {
                        output.push(Finding::new("large-file", name, 0, ""));
                    }
                } else {
                    if content.len() > MAX_STAGED_BYTES && !binary_approved(repo, &blob)? {
                        output.push(Finding::new("large-file", name, 0, ""));
                    }
                    if let Some(ref ps) = priv_scanner {
                        output.extend(ps.scan(name, "tracked path"));
                        output.extend(ps.scan(&String::from_utf8_lossy(&content), name));
                    }
                    text_items.push((name.clone(), content));
                }
            }
            if !text_items.is_empty() {
                output.extend(scan_text_batch_with_exceptions(Some(repo), &text_items)?);
            }
        }
        ScanMode::History => {
            let default_opts = vec![
                "--all".to_string(),
                "--full-history".to_string(),
                "-m".to_string(),
            ];
            let options = revisions.unwrap_or(&default_opts);
            let (bl_res, hist_res) = std::thread::scope(|s| {
                let bl_handle =
                    s.spawn(|| scanner(Some(repo), ScanMode::History, revisions, None, "metadata"));
                let hist_handle = s.spawn(|| -> Result<Vec<Finding>> {
                    let mut local_out = Vec::new();
                    let mut ref_metadata = git(repo, &["for-each-ref", "--format=%(refname)"])?;
                    if revisions.is_none() {
                        let tags = git(
                            repo,
                            &[
                                "for-each-ref",
                                "--format=%(objecttype) %(objectname)",
                                "refs/tags",
                            ],
                        )?;
                        for line in String::from_utf8_lossy(&tags).lines() {
                            let mut parts = line.split_whitespace();
                            if let (Some(kind), Some(oid)) = (parts.next(), parts.next())
                                && kind == "tag"
                            {
                                ref_metadata.extend(tag_metadata(repo, oid)?);
                                ref_metadata.push(b'\n');
                            }
                        }
                    }
                    let ref_text = String::from_utf8_lossy(&ref_metadata).to_string();
                    let mut log_args = vec![
                        "-c".to_string(),
                        "core.quotePath=false".to_string(),
                        "log".to_string(),
                    ];
                    log_args.extend(options.iter().cloned());
                    log_args.push("--format=%x1e%H%x1f%an <%ae>%x1f%B%x1f".to_string());
                    log_args.push("--name-only".to_string());
                    log_args.push("--no-ext-diff".to_string());
                    let log_str: Vec<&str> = log_args.iter().map(|s| s.as_str()).collect();
                    let raw_log_bytes = git(repo, &log_str)?;
                    let raw_log = String::from_utf8_lossy(&raw_log_bytes);

                    let mut meta_parts = vec![ref_text.clone()];
                    let mut priv_parts = if public { vec![ref_text] } else { Vec::new() };
                    let mut sensitive_history = Vec::new();

                    for record in raw_log.split('\x1e') {
                        if record.is_empty() {
                            continue;
                        }
                        let mut split1 = record.splitn(3, '\x1f');
                        let sha = split1.next().unwrap_or("");
                        let author = split1.next().unwrap_or("");
                        let rest = split1.next().unwrap_or("");
                        let (body, files_raw) = rest.rsplit_once('\x1f').unwrap_or((rest, ""));
                        meta_parts.push(format!("guard-commit:{sha}\n{body}\n{author}{files_raw}"));
                        if public {
                            priv_parts.push(format!("guard-commit:{sha}\n{body}\n{files_raw}"));
                            let offset = format!("{body}\n{author}")
                                .bytes()
                                .filter(|&b| b == b'\n')
                                .count()
                                + 1;
                            for (idx, name) in files_raw.lines().enumerate() {
                                if !name.is_empty() && sensitive_name(name, &ignored_dirs) {
                                    sensitive_history.push(Finding::new(
                                        "sensitive-filename-history",
                                        name,
                                        offset + idx,
                                        sha,
                                    ));
                                }
                            }
                        }
                    }
                    let text = meta_parts.join("");
                    let found = scanner(
                        Some(repo),
                        ScanMode::History,
                        None,
                        Some(text.as_bytes()),
                        "commit metadata",
                    )?;
                    if public {
                        let mut patch_args = vec![
                            "-c".to_string(),
                            "core.quotePath=false".to_string(),
                            "log".to_string(),
                        ];
                        patch_args.extend(options.iter().cloned());
                        patch_args.push("-p".to_string());
                        patch_args.push("--format=guard-commit:%H%n%B".to_string());
                        patch_args.push("--no-ext-diff".to_string());
                        patch_args.push("--no-textconv".to_string());
                        let patch_str: Vec<&str> = patch_args.iter().map(|s| s.as_str()).collect();
                        let patch = git(repo, &patch_str)?;
                        local_out
                            .extend(privacy_history(&String::from_utf8_lossy(&patch), config)?);
                        let priv_text = priv_parts.join("");
                        local_out.extend(metadata_sources(
                            privacy(&priv_text, "commit metadata", config)?,
                            &priv_text,
                        ));
                        let (auth_findings, _) = author_findings(repo, options, config)?;
                        local_out.extend(auth_findings);
                        local_out.extend(sensitive_history);
                    }
                    local_out.extend(metadata_sources(found, &text));
                    Ok(local_out)
                });
                (
                    bl_handle
                        .join()
                        .map_err(|_| GuardError::new("Scanner thread panicked.")),
                    hist_handle
                        .join()
                        .map_err(|_| GuardError::new("History thread panicked.")),
                )
            });
            output.extend(bl_res??);
            output.extend(hist_res??);
        }
    }

    Ok(deduplicate_findings(output))
}

fn scan_text_batch_with_exceptions(
    repo: Option<&Path>,
    contents: &[(String, Vec<u8>)],
) -> Result<Vec<Finding>> {
    if contents.is_empty() {
        return Ok(Vec::new());
    }
    if contents.len() == 1 {
        let (ref label, ref data) = contents[0];
        return scanner(repo, ScanMode::Staged, None, Some(data), label);
    }
    let mut joined = Vec::new();
    let mut ranges: Vec<(usize, usize, &str)> = Vec::new();
    let mut cursor = 1usize;
    for (label, data) in contents {
        let count =
            data.iter().filter(|&&b| b == b'\n').count() + usize::from(!data.ends_with(b"\n"));
        joined.extend_from_slice(data);
        if !data.ends_with(b"\n") {
            joined.push(b'\n');
        }
        ranges.push((cursor, cursor + count - 1, label.as_str()));
        cursor += count;
    }
    // Note: when scanning multiple files via stdin, betterleaks uses label "metadata" for fingerprinting;
    // we map each finding back to its source file and line.
    let mut findings = scanner(repo, ScanMode::Staged, None, Some(&joined), "metadata")?;
    for item in &mut findings {
        for &(start, end, label) in &ranges {
            if item.line >= start && item.line <= end {
                item.path = label.to_string();
                item.line = item.line - start + 1;
                break;
            }
        }
    }
    Ok(findings)
}

pub fn pushed_blob_findings(repo: &Path, revisions: &[String]) -> Result<Vec<Finding>> {
    let mut args = vec!["log".to_string()];
    args.extend(revisions.iter().cloned());
    args.extend([
        "--diff-filter=AMCR".to_string(),
        "--raw".to_string(),
        "--no-abbrev".to_string(),
        "--format=guard-commit:%H".to_string(),
        "-z".to_string(),
    ]);
    let str_args: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    let raw = git(repo, &str_args)?;
    let mut entries: Vec<(String, String, String)> = Vec::new();
    let mut seen: HashSet<(String, String)> = HashSet::new();
    let mut tokens = raw.split(|&b| b == 0);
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
            let status = fields.get(4).copied().unwrap_or("");
            let mut path = String::from_utf8_lossy(tokens.next().unwrap_or(&[])).to_string();
            if status.starts_with('R') || status.starts_with('C') {
                path = String::from_utf8_lossy(tokens.next().unwrap_or(&[])).to_string();
            }
            if fields.len() >= 4
                && matches!(fields[1], "100644" | "100755")
                && !fields[3].chars().all(|c| c == '0')
            {
                let oid = fields[3].to_string();
                if seen.insert((oid.clone(), path.clone())) {
                    entries.push((commit.clone(), oid, path));
                }
            }
        }
    }
    if entries.is_empty() {
        return Ok(Vec::new());
    }
    let public = repo_profile(repo)?.is_candidate();
    let mut oids: Vec<String> = Vec::new();
    let mut oid_set = HashSet::new();
    for (_, oid, _) in &entries {
        if oid_set.insert(oid.clone()) {
            oids.push(oid.clone());
        }
    }
    let mut request = oids.join("\n");
    request.push('\n');
    let meta = run(
        &[
            "git".to_string(),
            "cat-file".to_string(),
            "--batch-check=%(objecttype) %(objectsize)".to_string(),
        ],
        Some(repo),
        Some(request.as_bytes()),
        &[0],
        None,
    )?
    .stdout;
    let mut sizes: HashMap<String, usize> = HashMap::new();
    for (oid, line) in oids.iter().zip(String::from_utf8_lossy(&meta).lines()) {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() == 2
            && parts[0] == "blob"
            && let Ok(sz) = parts[1].parse::<usize>()
        {
            sizes.insert(oid.clone(), sz);
        }
    }
    let to_read: Vec<String> = oids
        .into_iter()
        .filter(|oid| {
            sizes
                .get(oid)
                .map(|&sz| public || sz > MAX_STAGED_BYTES)
                .unwrap_or(false)
        })
        .collect();
    if to_read.is_empty() {
        return Ok(Vec::new());
    }
    let approved: BTreeMap<String, serde_json::Value> =
        load_json(&approvals_dir(repo)?.join("binary-reviews.json"))?.unwrap_or_default();
    let mut batch_req = to_read.join("\n");
    batch_req.push('\n');
    let batch_out = run(
        &[
            "git".to_string(),
            "cat-file".to_string(),
            "--batch".to_string(),
        ],
        Some(repo),
        Some(batch_req.as_bytes()),
        &[0],
        None,
    )?
    .stdout;
    let mut cursor = Cursor::new(batch_out);
    let mut blob_info: HashMap<String, (String, bool, usize)> = HashMap::new();
    for oid in &to_read {
        let mut header_line = String::new();
        cursor.read_line(&mut header_line)?;
        let header: Vec<&str> = header_line.split_whitespace().collect();
        if header.len() != 3 || header[1] != "blob" {
            return Err(GuardError::new("Git did not return the pushed file."));
        }
        let size: usize = header[2]
            .parse()
            .map_err(|_| GuardError::new("Invalid pushed blob size."))?;
        let mut content = vec![0u8; size];
        cursor
            .read_exact(&mut content)
            .map_err(|_| GuardError::new("Git did not return the complete pushed file."))?;
        let mut nl = [0u8; 1];
        cursor
            .read_exact(&mut nl)
            .map_err(|_| GuardError::new("Git did not return the complete pushed file."))?;
        if nl[0] != b'\n' {
            return Err(GuardError::new(
                "Git did not return the complete pushed file.",
            ));
        }
        let digest = sha256_hex(&content);
        let is_bin = content.contains(&0);
        blob_info.insert(oid.clone(), (digest, is_bin, size));
    }
    let mut output = Vec::new();
    for (commit, oid, path) in entries {
        if let Some((digest, is_bin, size)) = blob_info.get(&oid) {
            if approved.contains_key(digest) {
                continue;
            }
            if public && *is_bin {
                output.push(Finding::new("binary-review", path, 0, commit));
            } else if *size > MAX_STAGED_BYTES {
                output.push(Finding::new("large-file", path, 0, commit));
            }
        }
    }
    Ok(output)
}

pub fn hook(repo: &Path, event: HookEvent, args: &[String], stdin: &[u8]) -> Result<Vec<Finding>> {
    match event {
        HookEvent::PreCommit => check(repo, ScanMode::Staged, None, None),
        HookEvent::CommitMsg => {
            if args.is_empty() {
                return Err(GuardError::new("Commit message path is missing."));
            }
            let data = fs::read(&args[0])?;
            let mut result = scanner(
                Some(repo),
                ScanMode::Staged,
                None,
                Some(&data),
                "commit message",
            )?;
            if repo_profile(repo)?.is_candidate() {
                let cfg = scoped_policy(Some(repo), None)?;
                result.extend(privacy(
                    &String::from_utf8_lossy(&data),
                    "commit message",
                    &cfg,
                )?);
            }
            Ok(result)
        }
        HookEvent::PrePush => {
            if args.len() < 2 {
                return Err(GuardError::new("Push remote arguments are missing."));
            }
            static HEX_RE: OnceLock<std::result::Result<Regex, String>> = OnceLock::new();
            let stdin_text = String::from_utf8(stdin.to_vec())
                .map_err(|_| GuardError::new("Push update format is invalid."))?;
            let hex_re = cached_regex(&HEX_RE, r"^[0-9a-f]{40}$|^[0-9a-f]{64}$")?;
            let mut updates = Vec::new();
            for line in stdin_text.lines() {
                let fields: Vec<&str> = line.split_whitespace().collect();
                if fields.len() != 4 {
                    return Err(GuardError::new("Push update format is invalid."));
                }
                let local = fields[1];
                let remote = fields[3];
                if !hex_re.is_match(local).unwrap_or(false)
                    || !hex_re.is_match(remote).unwrap_or(false)
                {
                    return Err(GuardError::new("Push object ID is invalid."));
                }
                updates.push((local.to_string(), remote.to_string()));
            }
            let mut output = Vec::new();
            let public = repo_profile(repo)?.is_candidate();
            for (local, remote) in updates {
                if local.chars().all(|c| c == '0') {
                    continue;
                }
                let opts = if remote.chars().all(|c| c == '0') {
                    let remote_ref_prefix = format!("refs/remotes/{}", args[0]);
                    let has_named_remote_refs = !public
                        && !args[0].contains(':')
                        && !args[0].contains('/')
                        && !git(repo, &["for-each-ref", "--count=1", &remote_ref_prefix])
                            .unwrap_or_default()
                            .is_empty();
                    let exclude = if public || has_named_remote_refs {
                        format!("--remotes={}", args[0])
                    } else {
                        "--remotes".to_string()
                    };
                    vec![local.clone(), "--not".to_string(), exclude]
                } else {
                    vec![format!("{remote}..{local}")]
                };
                output.extend(check(repo, ScanMode::History, Some(&opts), None)?);
                output.extend(pushed_blob_findings(repo, &opts)?);
                let annotation = tag_metadata(repo, &local)?;
                if !annotation.is_empty() {
                    output.extend(scanner(
                        Some(repo),
                        ScanMode::History,
                        None,
                        Some(&annotation),
                        "tag metadata",
                    )?);
                    if public {
                        let cfg = scoped_policy(Some(repo), None)?;
                        output.extend(privacy(
                            &String::from_utf8_lossy(&annotation),
                            "tag metadata",
                            &cfg,
                        )?);
                    }
                }
            }
            Ok(output)
        }
    }
}

pub fn check_text(
    data: &[u8],
    label: &str,
    profile: Profile,
    config: &Policy,
) -> Result<Vec<Finding>> {
    let mut findings = scanner(None, ScanMode::Staged, None, Some(data), label)?;
    if profile.is_candidate() {
        findings.extend(privacy(&String::from_utf8_lossy(data), label, config)?);
    }
    Ok(findings)
}

pub fn check_texts(
    contents: &[(String, Vec<u8>)],
    profile: Profile,
    config: &Policy,
) -> Result<Vec<Finding>> {
    if contents.is_empty() {
        return Ok(Vec::new());
    }
    if contents.len() == 1 {
        let (ref label, ref data) = contents[0];
        return check_text(data, label, profile, config);
    }
    let mut findings = scan_text_batch_with_exceptions(None, contents)?;
    if profile.is_candidate() {
        let ps = PrivacyScanner::compile(config)?;
        for (label, data) in contents {
            findings.extend(ps.scan(&String::from_utf8_lossy(data), label));
        }
    }
    Ok(findings)
}

pub fn strip_leading_newlines(slice: &[u8]) -> &[u8] {
    let mut idx = 0;
    while idx < slice.len() && slice[idx] == b'\n' {
        idx += 1;
    }
    &slice[idx..]
}

const FIXES: &[(&str, &str)] = &[
    (
        "scan-incomplete",
        "scan-incomplete: a privacy rule could not finish on this line. Shorten or split the line, then scan again.",
    ),
    (
        "personal-path",
        "personal-path: use /home/example/, $HOME or <home> in public text.",
    ),
    (
        "worktree-path",
        "worktree-path: use example-*, sample-*, demo-* or <checkout> names. Keep local paths in settings outside Git.",
    ),
    (
        "private-name",
        "private-name: remove the name. For a public product name of this repository, add it to [public_terms] in the policy. For a reviewed public Git author, use approve-finding.",
    ),
    (
        "private-repo-url",
        "private-repo-url: remove the repository link. For a reviewed public repository under private_repo_owner, add its OWNER/REPO name to public_repositories in policy.toml.",
    ),
    (
        "binary-review",
        "binary-review: inspect the file, then run repo-guard approve-binary FILE --note REASON.",
    ),
    (
        "large-file",
        "large-file: remove the large file or inspect it, then run repo-guard approve-binary FILE --note REASON.",
    ),
    (
        "media-review",
        "media-review: inspect each image or archive. For a current file, run repo-guard approve-binary FILE --note REASON. For deleted historical media, use repo-guard clean-history.",
    ),
    (
        "readme-checklist",
        "readme-checklist: remove the Testing, Validation or release checklist section from the README; keep proof in the private review. For an approved section, use approve-finding.",
    ),
    (
        "readme-broken-link",
        "readme-broken-link: fix or remove the broken local link or image path in the README.",
    ),
    (
        "readme-oversized-asset",
        "readme-oversized-asset: compress the README asset under 3 MB or approve it with repo-guard approve-binary FILE --note REASON.",
    ),
    (
        "github-description-em-dash",
        "github-description-em-dash: replace em-dash or spaced en-dash in the GitHub About description with plain punctuation.",
    ),
    (
        "github-description-length",
        "github-description-length: tighten the GitHub About description to one plain sentence (<= 100 chars).",
    ),
    (
        "credential",
        "Credential: remove it. For a fake test value, run repo-guard check --json, then repo-guard approve-finding --fingerprint HASH --note REASON.",
    ),
];

const NO_APPROVAL: &[&str] = &[
    "private-domain",
    "private-email",
    "private-repo-url",
    "sensitive-filename",
    "sensitive-filename-history",
    "release-asset-review",
    "secret-scanning-off",
    "missing-readme",
    "missing-license",
];

pub fn emit(findings: &[Finding], more: &str) -> bool {
    for item in findings.iter().take(100) {
        if let Some(ref msg) = item.message {
            println!("{}: {}:{} — {}", item.rule, item.path, item.line, msg);
        } else {
            println!("{}: {}:{}", item.rule, item.path, item.line);
        }
    }
    if findings.len() > 100 {
        println!("{} more findings. {}", findings.len() - 100, more);
    }
    if findings.is_empty() {
        println!(
            "No findings from active credential and repository policy checks. Review project-specific content before sharing."
        );
    }
    let rules: HashSet<&str> = findings.iter().map(|f| f.rule.as_str()).collect();
    let fix_keys: HashSet<&str> = FIXES.iter().map(|(k, _)| *k).collect();
    let no_approval: HashSet<&str> = NO_APPROVAL.iter().copied().collect();
    let plugin_rules: HashSet<&str> = findings
        .iter()
        .filter(|f| f.fix_hint.is_some() || f.message.is_some())
        .map(|f| f.rule.as_str())
        .collect();

    for (rule, fix) in FIXES {
        if rules.contains(*rule) {
            println!("{fix}");
        }
    }
    for item in findings {
        if let Some(ref hint) = item.fix_hint
            && !fix_keys.contains(item.rule.as_str())
        {
            println!("{}: {}", item.rule, hint);
        }
    }
    let has_credential = rules
        .iter()
        .any(|r| !fix_keys.contains(*r) && !no_approval.contains(*r) && !plugin_rules.contains(*r));
    if has_credential && let Some((_, cred_fix)) = FIXES.iter().find(|(k, _)| *k == "credential") {
        println!("{cred_fix}");
    }
    !findings.is_empty()
}
