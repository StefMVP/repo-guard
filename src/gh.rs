use crate::check::{check_texts, emit};
use crate::policy::scoped_policy;
use crate::process::{
    cached_regex, github_name, real_gh, repo_profile, repo_root, run, shell_quote,
};
use crate::types::{GuardError, Profile, Result};
use fancy_regex::Regex;
use std::collections::{BTreeMap, HashSet};
use std::env;
use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use tempfile::Builder;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FlagKind {
    Text,
    File,
    Value,
    Repo,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Visibility {
    Public,
    Private,
}

#[derive(Debug)]
pub struct GhPost {
    pub is_gist: bool,
    pub target: Option<String>,
    pub texts: Vec<(String, Vec<u8>)>,
    pub files: Vec<String>,
    pub visibility: Option<Visibility>,
    pub positional: Vec<usize>,
}

fn gh_post_flags(command: &str) -> Option<Vec<(&'static str, FlagKind)>> {
    let mut base = match command {
        "pr create" | "pr edit" | "issue create" | "issue edit" => vec![
            ("-t", FlagKind::Text),
            ("--title", FlagKind::Text),
            ("-b", FlagKind::Text),
            ("--body", FlagKind::Text),
            ("-F", FlagKind::File),
            ("--body-file", FlagKind::File),
        ],
        "pr comment" | "pr review" | "issue comment" => vec![
            ("-b", FlagKind::Text),
            ("--body", FlagKind::Text),
            ("-F", FlagKind::File),
            ("--body-file", FlagKind::File),
        ],
        "release create" | "release edit" => vec![
            ("-t", FlagKind::Text),
            ("--title", FlagKind::Text),
            ("-n", FlagKind::Text),
            ("--notes", FlagKind::Text),
            ("-F", FlagKind::File),
            ("--notes-file", FlagKind::File),
        ],
        "pr merge" => vec![
            ("-t", FlagKind::Text),
            ("--subject", FlagKind::Text),
            ("-b", FlagKind::Text),
            ("--body", FlagKind::Text),
            ("-F", FlagKind::File),
            ("--body-file", FlagKind::File),
        ],
        "repo create" => vec![
            ("-d", FlagKind::Text),
            ("--description", FlagKind::Text),
            ("-h", FlagKind::Text),
            ("--homepage", FlagKind::Text),
        ],
        "repo edit" => vec![
            ("-d", FlagKind::Text),
            ("--description", FlagKind::Text),
            ("-h", FlagKind::Text),
            ("--homepage", FlagKind::Text),
            ("--add-topic", FlagKind::Text),
        ],
        "gist create" => vec![
            ("-d", FlagKind::Text),
            ("--desc", FlagKind::Text),
            ("-f", FlagKind::Value),
            ("--filename", FlagKind::Value),
        ],
        "gist edit" => vec![
            ("-d", FlagKind::Text),
            ("--desc", FlagKind::Text),
            ("-a", FlagKind::File),
            ("--add", FlagKind::File),
            ("-f", FlagKind::Value),
            ("--filename", FlagKind::Value),
        ],
        _ => return None,
    };
    base.push(("-R", FlagKind::Repo));
    base.push(("--repo", FlagKind::Repo));
    Some(base)
}

pub fn gh_posts(argv: &[String]) -> Option<GhPost> {
    if argv.len() < 2 {
        return None;
    }
    let sub = if argv[1] == "new" {
        "create"
    } else {
        argv[1].as_str()
    };
    let command = format!("{} {sub}", argv[0]);
    let flags = gh_post_flags(&command)?;
    let flag_kind = |name: &str| flags.iter().find(|(k, _)| *k == name).map(|(_, v)| *v);

    let mut target = env::var("GH_REPO").ok().filter(|v| !v.is_empty());
    let mut texts = Vec::new();
    let mut files = Vec::new();
    let mut positional = Vec::new();
    let rest = &argv[2..];
    let mut index = 0usize;
    while index < rest.len() {
        let item = &rest[index];
        let mut name = item.as_str();
        let mut value: Option<String> = None;
        if item.starts_with("--") {
            if let Some((k, v)) = item.split_once('=') {
                name = k;
                value = Some(v.to_string());
            }
        } else if item.len() > 2 && flag_kind(&item[..2]).is_some() {
            name = &item[..2];
            let rem = &item[2..];
            value = Some(rem.strip_prefix('=').unwrap_or(rem).to_string());
        }
        let kind = flag_kind(name);
        if kind.is_some() && value.is_none() {
            index += 1;
            value = Some(rest.get(index).cloned().unwrap_or_default());
        }
        match kind {
            Some(FlagKind::Repo) => target = value,
            Some(FlagKind::Text) => {
                texts.push((name.to_string(), value.unwrap_or_default().into_bytes()));
            }
            Some(FlagKind::File) => files.push(value.unwrap_or_default()),
            Some(FlagKind::Value) => {}
            None => {
                if command == "gist create" && !item.starts_with('-') {
                    files.push(item.clone());
                    positional.push(index + 2);
                } else if matches!(command.as_str(), "repo create" | "repo edit" | "gist edit")
                    && !item.starts_with('-')
                    && target.is_none()
                {
                    target = Some(item.clone());
                }
            }
        }
        index += 1;
    }

    let visibility = if command == "repo create" {
        if rest.iter().any(|r| r == "--private" || r == "--internal") {
            Some(Visibility::Private)
        } else {
            Some(Visibility::Public)
        }
    } else if command == "gist create" {
        if rest.iter().any(|r| r == "-p" || r == "--public") {
            Some(Visibility::Public)
        } else {
            Some(Visibility::Private)
        }
    } else {
        None
    };

    Some(GhPost {
        is_gist: argv[0] == "gist",
        target,
        texts,
        files,
        visibility,
        positional: if command == "gist create" {
            positional
        } else {
            Vec::new()
        },
    })
}

pub fn makes_public(argv: &[String]) -> bool {
    if argv.iter().any(|a| a == "--help") {
        return false;
    }
    if argv.len() >= 2 && argv[0] == "repo" && matches!(argv[1].as_str(), "create" | "new") {
        return !argv.iter().any(|a| a == "--private" || a == "--internal");
    }
    if argv.len() >= 2 && argv[0] == "repo" && argv[1] == "edit" {
        if argv.iter().any(|a| a == "--visibility=public") {
            return true;
        }
        for pair in argv.windows(2) {
            if pair[0] == "--visibility" && pair[1] == "public" {
                return true;
            }
        }
    }
    false
}

pub fn is_binary(data: &[u8]) -> bool {
    let prefix = &data[..data.len().min(8192)];
    if prefix.contains(&0) {
        return true;
    }
    std::str::from_utf8(data).is_err()
}

pub fn linked_gists(contents: &[(String, Vec<u8>)], gh: &str) -> Result<Vec<(String, Vec<u8>)>> {
    static GIST_URL_RE: OnceLock<std::result::Result<Regex, String>> = OnceLock::new();
    let re = cached_regex(
        &GIST_URL_RE,
        r"gist\.github(?:usercontent)?\.com/[\w-]+/([0-9a-f]{20,})",
    )?;
    let mut seen = HashSet::new();
    let mut gists = Vec::new();
    for (_, data) in contents {
        let text = String::from_utf8_lossy(data);
        for caps in re.captures_iter(&text).map_while(|m| m.ok()) {
            if let Some(m) = caps.get(1) {
                let id = m.as_str().to_string();
                if seen.insert(id.clone()) {
                    gists.push(id);
                }
            }
        }
    }
    let mut output = Vec::new();
    for gist in gists {
        let data = run(
            &[
                gh.to_string(),
                "gist".to_string(),
                "view".to_string(),
                gist.clone(),
                "--raw".to_string(),
                "--allow-escape-sequences".to_string(),
            ],
            None,
            None,
            &[0],
            None,
        )?
        .stdout;
        output.push((format!("gist {gist}"), data));
    }
    Ok(output)
}

fn post_profile(target: Option<String>, gh: &str) -> (Profile, Option<String>) {
    let mut resolved_target = target;
    if let Ok(cwd) = env::current_dir()
        && let Ok(root) = repo_root(&cwd)
        && let Ok(local) = github_name(&root)
    {
        let t = resolved_target.clone().unwrap_or_else(|| local.clone());
        resolved_target = Some(t.clone());
        if local.eq_ignore_ascii_case(&t)
            && repo_profile(&root)
                .map(|p| p.is_candidate())
                .unwrap_or(false)
        {
            return (Profile::Candidate, Some(t));
        }
    }
    let Some(t) = resolved_target else {
        return (Profile::Candidate, None);
    };
    let res = Command::new(gh)
        .args(["api", &format!("repos/{t}"), "--jq", ".private"])
        .output();
    let profile = match res {
        Ok(o) if o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "true" => {
            Profile::Private
        }
        _ => Profile::Candidate,
    };
    (profile, Some(t))
}

fn gist_with_binaries(
    gh: &str,
    argv: &[String],
    positional: &[usize],
    binaries: &[usize],
    stdin: Option<&[u8]>,
) -> Result<i32> {
    let names: Vec<String> = binaries
        .iter()
        .map(|&idx| {
            Path::new(&argv[idx])
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_default()
        })
        .collect();
    let text_names: HashSet<String> = positional
        .iter()
        .filter(|idx| !binaries.contains(idx))
        .map(|&idx| {
            Path::new(&argv[idx])
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_default()
        })
        .collect();
    let unique_names: HashSet<&String> = names.iter().collect();
    if unique_names.len() != names.len() || names.iter().any(|n| text_names.contains(n)) {
        return Err(GuardError::new("Two gist files have the same name."));
    }
    let mut command: Vec<String> = argv
        .iter()
        .enumerate()
        .filter(|(idx, _)| !binaries.contains(idx))
        .map(|(_, v)| v.clone())
        .collect();

    let workspace = Builder::new().prefix("repo-guard-gist-").tempdir()?;
    if text_names.is_empty() {
        let readme = workspace.path().join("README.md");
        fs::write(&readme, format!("{}\n", names.join(" ")))?;
        command.push(readme.to_string_lossy().to_string());
    }

    let mut child = Command::new(gh)
        .args(&command)
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::inherit()
        })
        .stdout(Stdio::piped())
        .spawn()?;
    if let Some(bytes) = stdin
        && let Some(mut s) = child.stdin.take()
    {
        let _ = s.write_all(bytes);
    }
    let created = child.wait_with_output()?;
    if !created.status.success() {
        return Ok(created.status.code().unwrap_or(1));
    }
    let stdout_str = String::from_utf8_lossy(&created.stdout).to_string();
    let url = stdout_str.split_whitespace().last().unwrap_or("");
    let gist = url.trim_end_matches('/').rsplit('/').next().unwrap_or("");
    static GIST_ID_RE: OnceLock<std::result::Result<Regex, String>> = OnceLock::new();
    let gist_re = cached_regex(&GIST_ID_RE, r"^[0-9a-f]{20,}$")?;
    if !gist_re.is_match(gist).unwrap_or(false) {
        return Err(GuardError::new("gh printed no gist URL."));
    }
    let checkout = workspace.path().join("gist");
    let helper_val = format!("credential.helper=!{} auth git-credential", shell_quote(gh));
    let mut git_env: BTreeMap<String, String> = env::vars().collect();
    git_env.insert("GIT_TERMINAL_PROMPT".to_string(), "0".to_string());

    let push_res = (|| -> Result<()> {
        run(
            &[
                "git".to_string(),
                "-c".to_string(),
                "credential.helper=".to_string(),
                "-c".to_string(),
                helper_val.clone(),
                "clone".to_string(),
                "-q".to_string(),
                format!("https://gist.github.com/{gist}.git"),
                checkout.to_string_lossy().to_string(),
            ],
            None,
            None,
            &[0],
            Some(&git_env),
        )?;
        for (&idx, name) in binaries.iter().zip(names.iter()) {
            fs::copy(&argv[idx], checkout.join(name))?;
        }
        let email_out = run(
            &[
                "git".to_string(),
                "config".to_string(),
                "user.email".to_string(),
            ],
            Some(&checkout),
            None,
            &[0, 1],
            None,
        )?
        .stdout;
        let mut add_args = vec!["git".to_string(), "add".to_string(), "--".to_string()];
        add_args.extend(names.iter().cloned());
        run(&add_args, Some(&checkout), None, &[0], None)?;

        let mut commit_args = vec!["git".to_string()];
        if String::from_utf8_lossy(&email_out).trim().is_empty() {
            commit_args.extend([
                "-c".to_string(),
                "user.name=gist".to_string(),
                "-c".to_string(),
                "user.email=gist@users.noreply.github.com".to_string(),
            ]);
        }
        commit_args.extend([
            "commit".to_string(),
            "-q".to_string(),
            "-m".to_string(),
            "Add binary files".to_string(),
        ]);
        run(&commit_args, Some(&checkout), None, &[0], None)?;
        run(
            &[
                "git".to_string(),
                "-c".to_string(),
                "credential.helper=".to_string(),
                "-c".to_string(),
                helper_val,
                "push".to_string(),
                "-q".to_string(),
                "origin".to_string(),
                "HEAD".to_string(),
            ],
            Some(&checkout),
            None,
            &[0],
            Some(&git_env),
        )?;
        Ok(())
    })();

    if let Err(err) = push_res {
        eprintln!("repo-guard: {url} has the text files, but not the binary files.");
        return Err(err);
    }
    print!("{stdout_str}");
    Ok(0)
}

struct GhCheckResult {
    gh: String,
    post: Option<GhPost>,
    stdin_buf: Option<Vec<u8>>,
    findings: Vec<crate::types::Finding>,
}

pub fn gh_wrapper(argv: &[String]) -> i32 {
    if makes_public(argv) {
        eprintln!(
            "repo-guard: gh did not make the repository public. Create it with --private, then run repo-guard publish."
        );
        return 1;
    }
    let result = (|| -> Result<GhCheckResult> {
        let gh = real_gh()?;
        let Some(post) = gh_posts(argv) else {
            let err = Command::new(&gh).args(argv).exec();
            return Err(GuardError::from(err));
        };
        let mut stdin_buf: Option<Vec<u8>> = None;
        let mut contents = post.texts.clone();
        for name in &post.files {
            if name == "-" {
                let mut buf = Vec::new();
                io::stdin().read_to_end(&mut buf)?;
                contents.push(("stdin".to_string(), buf.clone()));
                stdin_buf = Some(buf);
            } else if Path::new(name).is_file() {
                contents.push((name.clone(), fs::read(name)?));
            }
        }
        let (profile, target) = if post.is_gist {
            let mut vis = post.visibility;
            if vis.is_none()
                && let Some(ref t) = post.target
            {
                let out = run(
                    &[
                        gh.clone(),
                        "api".to_string(),
                        format!("gists/{t}"),
                        "--jq".to_string(),
                        ".public".to_string(),
                    ],
                    None,
                    None,
                    &[0],
                    None,
                )?
                .stdout;
                vis = if String::from_utf8_lossy(&out).trim() == "true" {
                    Some(Visibility::Public)
                } else {
                    Some(Visibility::Private)
                };
            }
            let p = match vis {
                Some(Visibility::Public) => Profile::Candidate,
                Some(Visibility::Private) | None => Profile::Private,
            };
            (p, None)
        } else if let Some(vis) = post.visibility {
            let p = match vis {
                Visibility::Private => Profile::Private,
                Visibility::Public => Profile::Candidate,
            };
            (p, post.target.clone())
        } else {
            post_profile(post.target.clone(), &gh)
        };
        let config = scoped_policy(None, target.as_deref())?;
        if !post.is_gist {
            contents.extend(linked_gists(&contents, &gh)?);
        }
        let findings = check_texts(&contents, profile, &config)?;
        Ok(GhCheckResult {
            gh,
            post: Some(post),
            stdin_buf,
            findings,
        })
    })();

    let GhCheckResult {
        gh,
        post: post_opt,
        stdin_buf,
        findings,
    } = match result {
        Ok(v) => v,
        Err(err) => {
            eprintln!("repo-guard: {err} gh did not post the text.");
            return 2;
        }
    };

    if !findings.is_empty() {
        emit(&findings, "Use prepare-public for the full local audit.");
        eprintln!(
            "repo-guard: gh did not post the text. Remove the findings and run the command again."
        );
        return 1;
    }

    if let Some(post) = post_opt {
        let mut binaries = Vec::new();
        for &idx in &post.positional {
            if idx < argv.len()
                && argv[idx] != "-"
                && Path::new(&argv[idx]).is_file()
                && let Ok(bytes) = fs::read(&argv[idx])
                && is_binary(&bytes)
            {
                binaries.push(idx);
            }
        }
        if !binaries.is_empty() {
            return match gist_with_binaries(
                &gh,
                argv,
                &post.positional,
                &binaries,
                stdin_buf.as_deref(),
            ) {
                Ok(code) => code,
                Err(err) => {
                    eprintln!("repo-guard: {err}");
                    2
                }
            };
        }
    }

    if let Some(bytes) = stdin_buf {
        let mut child = match Command::new(&gh).args(argv).stdin(Stdio::piped()).spawn() {
            Ok(c) => c,
            Err(err) => {
                eprintln!("repo-guard: {err}");
                return 2;
            }
        };
        if let Some(mut s) = child.stdin.take() {
            let _ = s.write_all(&bytes);
        }
        return child.wait().ok().and_then(|s| s.code()).unwrap_or(1);
    }

    let err = Command::new(&gh).args(argv).exec();
    eprintln!("repo-guard: {err}");
    2
}
