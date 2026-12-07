use crate::check::binary_approved;
use crate::process::{repo_guard_root, sha256_hex};
use crate::types::{Finding, GuardError, Result, Severity};
use base64::Engine;
use chrono::Local;
use fancy_regex::Regex;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub const MAX_README_ASSET_BYTES: usize = 3_000_000;

/// Mechanical README lint checks (zero personal taste).
/// Checks:
/// 1. Broken local image/link targets (`readme-broken-link`)
/// 2. Missing alt text (`readme-missing-alt`)
/// 3. Oversized unapproved local assets > 3 MB (`readme-oversized-asset`)
/// 4. `<picture>` missing `prefers-color-scheme: dark` `<source>` (`readme-missing-dark-source`)
/// 5. Checklist/testing/validation headings (`readme-checklist`)
pub fn readme_check(repo: &Path) -> Result<Vec<Finding>> {
    let source = Source::new(repo, None);
    let Some((readme_name, text)) = source.readme()? else {
        return Ok(vec![Finding::new("missing-readme", "README.md", 0, "")]);
    };

    let mut findings = Vec::new();
    let external_re = Regex::new(r"^(?:[a-zA-Z][a-zA-Z0-9+.-]*:|//|#)").expect("valid regex");
    let md_img_re = Regex::new(r"!\[([^\]]*)\]\(([^)\s]+)(?:\s+[^)]*)?\)").expect("valid regex");
    let md_link_re = Regex::new(r"(?<!!)\[([^\]]*)\]\(([^)\s]+)(?:\s+[^)]*)?\)").expect("valid regex");
    let html_img_re = Regex::new(r"(?i)<img\b[^>]*>").expect("valid regex");
    let html_a_re = Regex::new(r"(?i)<a\b[^>]*>").expect("valid regex");
    let html_source_re = Regex::new(r"(?i)<source\b[^>]*>").expect("valid regex");
    let html_picture_re = Regex::new(r"(?is)<picture\b[^>]*>(.*?)</picture>").expect("valid regex");
    let alt_attr_re = Regex::new(r#"(?i)\balt=["']([^"']*)["']"#).expect("valid regex");
    let src_attr_re = Regex::new(r#"(?i)\bsrc=["']([^"']*)["']"#).expect("valid regex");
    let srcset_attr_re = Regex::new(r#"(?i)\bsrcset=["']([^"']*)["']"#).expect("valid regex");
    let href_attr_re = Regex::new(r#"(?i)\bhref=["']([^"']*)["']"#).expect("valid regex");
    let dark_media_re = Regex::new(r"(?i)prefers-color-scheme:\s*dark").expect("valid regex");
    let checklist_re =
        Regex::new(r"(?i)^#{1,6}\s+(?:testing|tests|validation|release checklist)\s*$")
            .expect("valid regex");

    let mut in_fence = false;
    let mut checked_assets: BTreeSet<String> = BTreeSet::new();

    for (idx, line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = line.trim_start();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            continue;
        }

        if checklist_re.is_match(line).unwrap_or(false) {
            findings.push(Finding::new("readme-checklist", &readme_name, line_no, ""));
        }

        // Markdown images: ![alt](target)
        for caps in md_img_re.captures_iter(line).map_while(|m| m.ok()) {
            let alt = caps.get(1).map(|m| m.as_str()).unwrap_or("");
            let target = caps.get(2).map(|m| m.as_str()).unwrap_or("");
            if alt.trim().is_empty() {
                findings.push(
                    Finding::new("readme-missing-alt", &readme_name, line_no, "").with_details(
                        Severity::Error,
                        format!("image missing alt text: {target}"),
                        None,
                    ),
                );
            }
            check_local_target(
                repo,
                &readme_name,
                line_no,
                target,
                true,
                &external_re,
                &mut checked_assets,
                &mut findings,
            )?;
        }

        // Markdown links: [text](target)
        for caps in md_link_re.captures_iter(line).map_while(|m| m.ok()) {
            let target = caps.get(2).map(|m| m.as_str()).unwrap_or("");
            check_local_target(
                repo,
                &readme_name,
                line_no,
                target,
                false,
                &external_re,
                &mut checked_assets,
                &mut findings,
            )?;
        }

        // HTML <img> tags
        for mat in html_img_re.find_iter(line).map_while(|m| m.ok()) {
            let tag = mat.as_str();
            let alt = alt_attr_re
                .captures(tag)
                .ok()
                .flatten()
                .and_then(|c| c.get(1))
                .map(|m| m.as_str())
                .unwrap_or("");
            let src = src_attr_re
                .captures(tag)
                .ok()
                .flatten()
                .and_then(|c| c.get(1))
                .map(|m| m.as_str())
                .unwrap_or("");
            if alt.trim().is_empty() {
                findings.push(
                    Finding::new("readme-missing-alt", &readme_name, line_no, "").with_details(
                        Severity::Error,
                        format!("image missing alt text: {src}"),
                        None,
                    ),
                );
            }
            if !src.is_empty() {
                check_local_target(
                    repo,
                    &readme_name,
                    line_no,
                    src,
                    true,
                    &external_re,
                    &mut checked_assets,
                    &mut findings,
                )?;
            }
        }

        // HTML <source srcset="..."> tags
        for mat in html_source_re.find_iter(line).map_while(|m| m.ok()) {
            let tag = mat.as_str();
            if let Ok(Some(caps)) = srcset_attr_re.captures(tag) {
                let raw = caps.get(1).map(|m| m.as_str()).unwrap_or("");
                let target = raw
                    .split(',')
                    .next()
                    .unwrap_or("")
                    .split_whitespace()
                    .next()
                    .unwrap_or("");
                if !target.is_empty() {
                    check_local_target(
                        repo,
                        &readme_name,
                        line_no,
                        target,
                        true,
                        &external_re,
                        &mut checked_assets,
                        &mut findings,
                    )?;
                }
            }
        }

        // HTML <a href="..."> tags
        for mat in html_a_re.find_iter(line).map_while(|m| m.ok()) {
            let tag = mat.as_str();
            if let Ok(Some(caps)) = href_attr_re.captures(tag) {
                let target = caps.get(1).map(|m| m.as_str()).unwrap_or("");
                if !target.is_empty() {
                    check_local_target(
                        repo,
                        &readme_name,
                        line_no,
                        target,
                        false,
                        &external_re,
                        &mut checked_assets,
                        &mut findings,
                    )?;
                }
            }
        }
    }

    // Multi-line <picture> check for missing dark-mode source
    for caps in html_picture_re.captures_iter(&text).map_while(|m| m.ok()) {
        let full = caps.get(0).unwrap();
        let inner = caps.get(1).map(|m| m.as_str()).unwrap_or("");
        if !dark_media_re.is_match(inner).unwrap_or(false) {
            let line_no = text[..full.start()].bytes().filter(|&b| b == b'\n').count() + 1;
            findings.push(
                Finding::new("readme-missing-dark-source", &readme_name, line_no, "").with_details(
                    Severity::Warning,
                    "picture element has no prefers-color-scheme: dark source",
                    None,
                ),
            );
        }
    }

    Ok(findings)
}

#[allow(clippy::too_many_arguments)]
fn check_local_target(
    repo: &Path,
    readme_name: &str,
    line_no: usize,
    raw_target: &str,
    is_asset: bool,
    external_re: &Regex,
    checked_assets: &mut BTreeSet<String>,
    findings: &mut Vec<Finding>,
) -> Result<()> {
    let trimmed = raw_target.trim().trim_matches(|c| c == '<' || c == '>');
    if trimmed.is_empty() || external_re.is_match(trimmed).unwrap_or(false) {
        return Ok(());
    }
    let clean = trimmed
        .split('#')
        .next()
        .unwrap_or("")
        .split('?')
        .next()
        .unwrap_or("");
    if clean.is_empty() {
        return Ok(());
    }
    let resolved = resolve_posix_path(readme_name, clean);
    let disk_path = repo.join(&resolved);
    if !disk_path.exists() {
        findings.push(
            Finding::new("readme-broken-link", readme_name, line_no, "").with_details(
                Severity::Error,
                format!("missing local target: {resolved}"),
                None,
            ),
        );
        return Ok(());
    }
    if is_asset && disk_path.is_file() && checked_assets.insert(resolved.clone()) {
        let meta = fs::metadata(&disk_path)?;
        if meta.len() as usize > MAX_README_ASSET_BYTES {
            let bytes = fs::read(&disk_path)?;
            let digest = sha256_hex(&bytes);
            if !binary_approved(repo, &digest)? {
                let mb = meta.len() as f64 / 1_000_000.0;
                findings.push(
                    Finding::new("readme-oversized-asset", &resolved, line_no, "").with_details(
                        Severity::Error,
                        format!("{resolved} is {mb:.1} MB (limit 3.0 MB)"),
                        None,
                    ),
                );
            }
        }
    }
    Ok(())
}

// ---------- README Preview ----------

fn git_preview(repo: &Path, args: &[&str], check: bool) -> Result<std::process::Output> {
    let output = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()?;
    if check && !output.status.success() {
        return Err(GuardError::new(format!(
            "git {} failed in {}",
            args.first().copied().unwrap_or(""),
            repo.display()
        )));
    }
    Ok(output)
}

fn preview_github_name(repo: &Path) -> Result<String> {
    let out = git_preview(repo, &["remote", "get-url", "origin"], false)?;
    let url = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let re = Regex::new(r"github\.com[:/]([^/]+/[^/]+?)(?:\.git)?/?$").expect("valid regex");
    let caps = re
        .captures(&url)
        .ok()
        .flatten()
        .ok_or_else(|| GuardError::new(format!("{}: origin is not a GitHub repository", repo.display())))?;
    Ok(caps.get(1).unwrap().as_str().to_string())
}

fn default_ref(repo: &Path) -> Result<Option<String>> {
    let res = git_preview(repo, &["symbolic-ref", "--quiet", "refs/remotes/origin/HEAD"], false)?;
    if res.status.success() {
        let s = String::from_utf8_lossy(&res.stdout).trim().to_string();
        return Ok(Some(s.strip_prefix("refs/").unwrap_or(&s).to_string()));
    }
    for name in ["remotes/origin/main", "remotes/origin/master"] {
        if git_preview(repo, &["rev-parse", "--verify", "--quiet", name], false)?
            .status
            .success()
        {
            return Ok(Some(name.to_string()));
        }
    }
    Ok(None)
}

pub struct Source<'a> {
    repo: &'a Path,
    git_ref: Option<&'a str>,
}

impl<'a> Source<'a> {
    pub fn new(repo: &'a Path, git_ref: Option<&'a str>) -> Self {
        Self { repo, git_ref }
    }

    pub fn read(&self, path: &str) -> Result<Option<Vec<u8>>> {
        if let Some(r) = self.git_ref {
            let out = git_preview(self.repo, &["show", &format!("{r}:{path}")], false)?;
            if out.status.success() {
                Ok(Some(out.stdout))
            } else {
                Ok(None)
            }
        } else {
            let file = self.repo.join(path);
            if file.is_file() {
                Ok(Some(fs::read(file)?))
            } else {
                Ok(None)
            }
        }
    }

    pub fn readme(&self) -> Result<Option<(String, String)>> {
        let mut names: Vec<String> = if let Some(r) = self.git_ref {
            let out = git_preview(self.repo, &["ls-tree", "--name-only", r], true)?;
            String::from_utf8_lossy(&out.stdout)
                .lines()
                .map(|s| s.to_string())
                .collect()
        } else {
            fs::read_dir(self.repo)?
                .filter_map(|e| e.ok())
                .filter(|e| e.path().is_file())
                .filter_map(|e| e.file_name().to_str().map(|s| s.to_string()))
                .collect()
        };
        names.sort_by(|a, b| {
            let a_pref = a.to_lowercase() != "readme.md";
            let b_pref = b.to_lowercase() != "readme.md";
            (a_pref, a).cmp(&(b_pref, b))
        });
        for name in names {
            if name.to_lowercase().starts_with("readme")
                && let Some(bytes) = self.read(&name)? {
                    return Ok(Some((name, String::from_utf8_lossy(&bytes).to_string())));
                }
        }
        Ok(None)
    }
}

fn render_markdown(gh: &str, text: &str, context: &str) -> Result<String> {
    let body = serde_json::to_vec(&json!({"text": text, "mode": "gfm", "context": context}))?;
    let mut child = Command::new(gh)
        .args(["api", "--method", "POST", "/markdown", "--input", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(&body);
    }
    let output = child.wait_with_output()?;
    if !output.status.success() {
        return Err(GuardError::new(format!(
            "GitHub Markdown API failed for {context}: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).to_string())
}

pub fn theme_html(html: &str, theme: &str) -> String {
    let other = if theme == "dark" { "light" } else { "dark" };
    let picture_re = Regex::new(r"(?is)<picture\b[^>]*>(.*?)</picture>").expect("valid regex");
    let source_re = Regex::new(r"(?i)<source\b[^>]*>").expect("valid regex");
    let img_re = Regex::new(r"(?i)<img\b[^>]*>").expect("valid regex");
    let media_re = Regex::new(r#"media="([^"]*)""#).expect("valid regex");
    let srcset_re = Regex::new(r#"srcset="([^"]*)""#).expect("valid regex");
    let src_re = Regex::new(r#"\bsrc="[^"]*""#).expect("valid regex");

    let step1 = replace_all_fancy(&picture_re, html, |caps| {
        let inner = caps.get(1).map(|m| m.as_str()).unwrap_or("");
        let mut chosen: Option<String> = None;
        for tag in source_re.find_iter(inner).map_while(|m| m.ok()) {
            let t = tag.as_str();
            let media = media_re
                .captures(t)
                .ok()
                .flatten()
                .and_then(|c| c.get(1))
                .map(|m| m.as_str());
            let srcset = srcset_re
                .captures(t)
                .ok()
                .flatten()
                .and_then(|c| c.get(1))
                .map(|m| m.as_str());
            if let (Some(m), Some(s)) = (media, srcset)
                && m.replace("  ", " ")
                    .contains(&format!("prefers-color-scheme: {theme}"))
                    && chosen.is_none()
                {
                    chosen = s
                        .split(',')
                        .next()
                        .and_then(|p| p.split_whitespace().next())
                        .map(|p| p.to_string());
                }
        }
        let without_sources = replace_all_fancy(&source_re, inner, |_| String::new());
        if let Some(ch) = chosen {
            let mut replaced = false;
            replace_all_fancy(&img_re, &without_sources, |img_caps| {
                let tag = img_caps.get(0).unwrap().as_str();
                if replaced {
                    return tag.to_string();
                }
                replaced = true;
                let mut src_done = false;
                replace_all_fancy(&src_re, tag, |s_caps| {
                    if src_done {
                        return s_caps.get(0).unwrap().as_str().to_string();
                    }
                    src_done = true;
                    format!("src=\"{ch}\"")
                })
            })
        } else {
            without_sources
        }
    });

    let hide_marker = format!("#gh-{other}-mode-only\"");
    replace_all_fancy(&img_re, &step1, |caps| {
        let tag = caps.get(0).unwrap().as_str();
        if tag.contains(&hide_marker) {
            String::new()
        } else {
            tag.to_string()
        }
    })
}

fn resolve_posix_path(readme: &str, value: &str) -> String {
    let base = Path::new(readme)
        .parent()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_default();
    let unescaped = html_unescape(value);
    let clean = unescaped
        .split('#')
        .next()
        .unwrap_or("")
        .split('?')
        .next()
        .unwrap_or("");
    let combined = if base.is_empty() {
        clean.to_string()
    } else {
        format!("{base}/{clean}")
    };
    let mut parts: Vec<&str> = Vec::new();
    for part in combined.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            parts.pop();
        } else {
            parts.push(part);
        }
    }
    parts.join("/")
}

pub fn localize(
    html: &str,
    source: &Source<'_>,
    readme: &str,
    name: &str,
    branch: &str,
    images: &mut BTreeMap<String, String>,
    mut sizes: Option<&mut BTreeMap<String, usize>>,
) -> Result<String> {
    let attr_re = Regex::new(r#"(?i)\b(src|srcset|href)="([^"]*)""#).expect("valid regex");
    let external_re = Regex::new(r"^(?:[a-zA-Z][a-zA-Z0-9+.-]*:|//|#)").expect("valid regex");

    let mut out = String::with_capacity(html.len());
    let mut last = 0usize;
    for caps in attr_re.captures_iter(html).map_while(|m| m.ok()) {
        let full = caps.get(0).unwrap();
        let key = caps.get(1).unwrap().as_str();
        let value = caps.get(2).unwrap().as_str();
        out.push_str(&html[last..full.start()]);
        last = full.end();

        if value.is_empty() || external_re.is_match(value).unwrap_or(false) {
            out.push_str(full.as_str());
            continue;
        }
        if key.eq_ignore_ascii_case("href") {
            let resolved = resolve_posix_path(readme, value);
            out.push_str(&format!(
                "{key}=\"https://github.com/{name}/blob/{branch}/{}\"",
                html_escape(&resolved)
            ));
            continue;
        }
        let first_val = if key.eq_ignore_ascii_case("srcset") {
            value.split_whitespace().next().unwrap_or("")
        } else {
            value
        };
        let path = resolve_posix_path(readme, first_val);
        let Some(data) = source.read(&path)? else {
            let esc = html_escape(&path);
            out.push_str(&format!("{key}=\"missing:{esc}\" data-missing=\"{esc}\""));
            continue;
        };
        if let Some(ref mut sz_map) = sizes {
            sz_map.insert(path.clone(), data.len());
        }
        let digest = sha256_hex(&data)[..16].to_string();
        if !images.contains_key(&digest) {
            let kind = guess_mime(&path);
            let encoded = base64::engine::general_purpose::STANDARD.encode(&data);
            images.insert(digest.clone(), format!("data:{kind};base64,{encoded}"));
        }
        out.push_str(&format!("{key}=\"rgimg:{digest}\""));
    }
    out.push_str(&html[last..]);
    Ok(out)
}

pub fn layout_warnings(html: &str, sizes: &BTreeMap<String, usize>) -> Vec<String> {
    let img_re = Regex::new(r"(?i)<img\b[^>]*>").expect("valid regex");
    let alt_re = Regex::new(r#"\balt="([^"]*)""#).expect("valid regex");
    let src_re = Regex::new(r#"\bsrc="([^"]*)""#).expect("valid regex");
    let picture_re = Regex::new(r"(?is)<picture\b[^>]*>(.*?)</picture>").expect("valid regex");
    let dark_re = Regex::new(r"prefers-color-scheme:\s*dark").expect("valid regex");

    let mut warnings = Vec::new();
    for mat in img_re.find_iter(html).map_while(|m| m.ok()) {
        let tag = mat.as_str();
        let alt = alt_re
            .captures(tag)
            .ok()
            .flatten()
            .and_then(|c| c.get(1))
            .map(|m| m.as_str());
        let src = src_re
            .captures(tag)
            .ok()
            .flatten()
            .and_then(|c| c.get(1))
            .map(|m| m.as_str());
        if alt.map(|a| a.trim().is_empty()).unwrap_or(true) {
            let label = src.unwrap_or(&tag[..tag.len().min(60)]);
            warnings.push(format!("no alt text: {label}"));
        }
    }
    for caps in picture_re.captures_iter(html).map_while(|m| m.ok()) {
        let inner = caps.get(1).map(|m| m.as_str()).unwrap_or("");
        if !dark_re.is_match(inner).unwrap_or(false) {
            warnings.push("picture with no dark source".to_string());
        }
    }
    for (path, size) in sizes {
        if *size > MAX_README_ASSET_BYTES {
            let mb = *size as f64 / 1e6;
            warnings.push(format!("{path} is {mb:.1} MB (limit 3 MB)"));
        }
    }
    warnings
}

fn render_version(
    repo: &Path,
    git_ref: Option<&str>,
    name: &str,
    branch: &str,
    gh: &str,
    images: &mut BTreeMap<String, String>,
) -> Result<Option<Value>> {
    let source = Source::new(repo, git_ref);
    let Some((readme, text)) = source.readme()? else {
        return Ok(None);
    };
    let html = render_markdown(gh, &text, name)?;
    let mut sizes = BTreeMap::new();
    let light = localize(
        &theme_html(&html, "light"),
        &source,
        &readme,
        name,
        branch,
        images,
        Some(&mut sizes),
    )?;
    let dark = localize(
        &theme_html(&html, "dark"),
        &source,
        &readme,
        name,
        branch,
        images,
        Some(&mut sizes),
    )?;
    let missing_re = Regex::new(r#"data-missing="([^"]*)""#).expect("valid regex");
    let combined = format!("{light}{dark}");
    let mut missing: BTreeSet<String> = BTreeSet::new();
    for caps in missing_re.captures_iter(&combined).map_while(|m| m.ok()) {
        if let Some(m) = caps.get(1) {
            missing.insert(m.as_str().to_string());
        }
    }
    let warnings = layout_warnings(&html, &sizes);
    Ok(Some(json!({
        "readme": readme,
        "text": text,
        "missing": missing.into_iter().collect::<Vec<_>>(),
        "warnings": warnings,
        "light": light,
        "dark": dark,
    })))
}

pub fn preview(repos: &[PathBuf], output: &Path, gh: &str) -> Result<Value> {
    let mut images = BTreeMap::new();
    let mut entries = Vec::new();
    for path in repos {
        let top = git_preview(path, &["rev-parse", "--show-toplevel"], true)?;
        let repo = PathBuf::from(String::from_utf8_lossy(&top.stdout).trim());
        let name = preview_github_name(&repo)?;
        let head = String::from_utf8_lossy(
            &git_preview(&repo, &["rev-parse", "--short", "HEAD"], true)?.stdout,
        )
        .trim()
        .to_string();
        let branch = String::from_utf8_lossy(
            &git_preview(&repo, &["rev-parse", "--abbrev-ref", "HEAD"], true)?.stdout,
        )
        .trim()
        .to_string();
        let dirty = !String::from_utf8_lossy(
            &git_preview(&repo, &["status", "--porcelain"], true)?.stdout,
        )
        .trim()
        .is_empty();
        let base = default_ref(&repo)?;
        let links = base
            .as_deref()
            .and_then(|b| b.rsplit('/').next())
            .unwrap_or(&branch)
            .to_string();
        let new_ver = render_version(&repo, None, &name, &links, gh, &mut images)?;
        let mut cur_ver = match base.as_deref() {
            Some(b) => render_version(&repo, Some(b), &name, &links, gh, &mut images)?,
            None => None,
        };
        if let (Some(c), Some(n)) = (&cur_ver, &new_ver)
            && c.get("text") == n.get("text") && c.get("light") == n.get("light") {
                cur_ver = None;
            }
        entries.push(json!({
            "name": name,
            "path": repo.to_string_lossy(),
            "branch": branch,
            "head": head,
            "dirty": dirty,
            "base": base,
            "new": new_ver,
            "current": cur_ver,
        }));
    }

    let css_dir = repo_guard_root().join("assets/github-markdown-css");
    let light_css = fs::read_to_string(css_dir.join("github-markdown-light.css"))?;
    let dark_css = fs::read_to_string(css_dir.join("github-markdown-dark.css"))?;
    let data = serde_json::to_string(&json!({
        "repos": entries,
        "images": images,
        "css": { "light": light_css, "dark": dark_css },
    }))?
    .replace("</", "<\\/");
    let stamp = Local::now().format("%Y-%m-%d %H:%M").to_string();
    let html_doc = PREVIEW_TEMPLATE
        .replace("__DATA__", &data)
        .replace("__STAMP__", &stamp);

    let resolved_out = if output.is_absolute() {
        output.to_path_buf()
    } else {
        std::env::current_dir()?.join(output)
    };
    if let Some(parent) = resolved_out.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&resolved_out, html_doc)?;

    let summary: Vec<Value> = entries
        .iter()
        .map(|item| {
            let new_obj = item.get("new").and_then(|v| v.as_object());
            json!({
                "name": item["name"],
                "path": item["path"],
                "branch": item["branch"],
                "head": item["head"],
                "readme": new_obj.and_then(|o| o.get("readme")).cloned().unwrap_or(Value::Null),
                "missing": new_obj.and_then(|o| o.get("missing")).cloned().unwrap_or_else(|| json!([])),
                "warnings": new_obj.and_then(|o| o.get("warnings")).cloned().unwrap_or_else(|| json!([])),
                "changed": !item["current"].is_null(),
            })
        })
        .collect();
    Ok(json!({
        "output": resolved_out.to_string_lossy(),
        "repos": summary,
    }))
}

fn replace_all_fancy<F>(re: &Regex, text: &str, mut replacer: F) -> String
where
    F: FnMut(&fancy_regex::Captures<'_>) -> String,
{
    let mut out = String::with_capacity(text.len());
    let mut last = 0usize;
    for caps in re.captures_iter(text).map_while(|m| m.ok()) {
        let m = caps.get(0).unwrap();
        out.push_str(&text[last..m.start()]);
        out.push_str(&replacer(&caps));
        last = m.end();
    }
    out.push_str(&text[last..]);
    out
}

pub fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

fn html_unescape(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#x27;", "'")
        .replace("&#39;", "'")
}

fn guess_mime(path: &str) -> &'static str {
    let lower = path.to_lowercase();
    if lower.ends_with(".png") {
        "image/png"
    } else if lower.ends_with(".jpg") || lower.ends_with(".jpeg") {
        "image/jpeg"
    } else if lower.ends_with(".gif") {
        "image/gif"
    } else if lower.ends_with(".webp") {
        "image/webp"
    } else if lower.ends_with(".svg") {
        "image/svg+xml"
    } else if lower.ends_with(".mp4") {
        "video/mp4"
    } else if lower.ends_with(".pdf") {
        "application/pdf"
    } else {
        "application/octet-stream"
    }
}

const PREVIEW_TEMPLATE: &str = r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>README preview</title>
<style>
*{box-sizing:border-box}
body{margin:0;font:13px/1.4 -apple-system,BlinkMacSystemFont,"Segoe UI","Noto Sans",Helvetica,Arial,sans-serif;background:#f6f8fa;color:#1f2328}
header{position:sticky;top:0;z-index:2;display:flex;flex-wrap:wrap;gap:8px 14px;align-items:center;padding:8px 14px;background:#fff;border-bottom:1px solid #d1d9e0}
header h1{font-size:14px;margin:0 6px 0 0}
select,button{font:inherit;padding:3px 8px;border:1px solid #d1d9e0;border-radius:6px;background:#f6f8fa;color:inherit;cursor:pointer}
.seg{display:inline-flex}.seg button{border-radius:0;margin-left:-1px}.seg button:first-child{border-radius:6px 0 0 6px;margin:0}.seg button:last-child{border-radius:0 6px 6px 0}
.seg button[aria-pressed=true]{background:#1f2328;color:#fff;border-color:#1f2328}
button:disabled{opacity:.4;cursor:default}
.meta{color:#59636e}.meta code{font-size:12px}.warn{color:#d1242f;font-weight:600}
main{display:flex;flex-wrap:wrap;gap:16px;justify-content:safe center;align-items:flex-start;padding:16px}
.col{flex:0 1 auto;max-width:100%;display:flex;flex-direction:column;gap:6px}
.col>span{font-weight:600;color:#59636e}
iframe{border:0;display:block;max-width:100%;border-radius:6px;background:transparent}
.empty{padding:40px;color:#59636e}
</style></head><body>
<header>
<h1>README preview</h1>
<button id="prev" title="Previous (left arrow)">&larr;</button><select id="repo"></select><button id="next" title="Next (right arrow)">&rarr;</button>
<span class="seg" id="theme"><button data-v="light">Light</button><button data-v="dark">Dark</button><button data-v="both">Both</button></span>
<span class="seg" id="ver"><button data-v="new">New</button><button data-v="current">Live on GitHub</button></span>
<span class="seg" id="width"><button data-v="desktop">Desktop</button><button data-v="phone">Phone</button></span>
<span class="meta" id="meta"></span>
</header>
<main id="out"></main>
<script id="data" type="application/json">__DATA__</script>
<script>
const D = JSON.parse(document.getElementById('data').textContent);
const BG = {light: '#ffffff', dark: '#0d1117'}, LINE = {light: '#d1d9e0', dark: '#3d444d'}, MUTED = {light: '#59636e', dark: '#9198a1'};
const WIDTH = {desktop: 924, phone: 390};
const q = new URLSearchParams(location.hash.slice(1));
const s = {repo: q.get('repo') || D.repos[0]?.name, theme: q.get('theme') || 'both', ver: q.get('ver') || 'new', width: q.get('width') || 'desktop'};
const sel = document.getElementById('repo');
for (const r of D.repos) sel.add(new Option(r.name.split('/')[1] + (r.current ? '' : ' (no change)'), r.name));
const img = h => h.replace(/rgimg:([0-9a-f]{16})/g, (_, k) => D.images[k] || '');
function doc(html, theme) {
  const pad = s.width === 'phone' ? 16 : 32;
  return `<!doctype html><html><head><meta charset="utf-8"><style>${D.css[theme]}
html,body{margin:0;background:${BG[theme]};color-scheme:${theme}}
.box{border:1px solid ${LINE[theme]};border-radius:6px;background:${BG[theme]}}
.tab{padding:8px 16px;border-bottom:1px solid ${LINE[theme]};font:600 14px -apple-system,BlinkMacSystemFont,"Segoe UI","Noto Sans",Helvetica,Arial,sans-serif;color:${MUTED[theme]}}
.markdown-body{padding:${pad}px;background:${BG[theme]}}
[data-missing]{outline:2px dashed #d1242f;min-width:40px;min-height:20px}</style></head>
<body><div class="box"><div class="tab">README</div><article class="markdown-body">${img(html)}</article></div>
<script>for (const a of document.links) a.target = '_blank';
const post = () => parent.postMessage({readmeHeight: document.documentElement.scrollHeight}, '*');
new ResizeObserver(post).observe(document.documentElement); addEventListener('load', post); post();<\/script></body></html>`;
}
function frame(html, theme) {
  const f = document.createElement('iframe');
  f.style.width = WIDTH[s.width] + 'px';
  f.style.height = '400px';
  f.srcdoc = doc(html, theme);
  return f;
}
addEventListener('message', e => {
  const f = [...document.querySelectorAll('iframe')].find(x => x.contentWindow === e.source);
  if (f && e.data?.readmeHeight) f.style.height = e.data.readmeHeight + 'px';
});
function show() {
  const r = D.repos.find(x => x.name === s.repo) || D.repos[0];
  if (!r) { document.getElementById('out').innerHTML = '<p class="empty">No repositories.</p>'; return; }
  s.repo = r.name; sel.value = r.name;
  if (s.ver === 'current' && !r.current) s.ver = 'new';
  for (const [id, key] of [['theme', 'theme'], ['ver', 'ver'], ['width', 'width']])
    for (const b of document.querySelectorAll(`#${id} button`)) b.setAttribute('aria-pressed', b.dataset.v === s[key]);
  document.querySelector('#ver [data-v=current]').disabled = !r.current;
  const v = r[s.ver];
  const meta = [`<code>${r.branch}@${r.head}</code>`, `<code>${r.path}</code>`];
  if (r.dirty) meta.push('<span class="warn">uncommitted changes</span>');
  if (v?.missing?.length) meta.push(`<span class="warn">missing: ${v.missing.join(', ')}</span>`);
  if (v?.warnings?.length) meta.push(`<span class="warn">${v.warnings.join('; ')}</span>`);
  document.getElementById('meta').innerHTML = meta.join(' &middot; ');
  const out = document.getElementById('out');
  out.innerHTML = '';
  if (!v) { out.innerHTML = '<p class="empty">No README.</p>'; return; }
  for (const theme of s.theme === 'both' ? ['light', 'dark'] : [s.theme]) {
    const col = document.createElement('div');
    col.className = 'col';
    if (s.theme === 'both') col.append(Object.assign(document.createElement('span'), {textContent: theme === 'light' ? 'Light' : 'Dark'}));
    col.append(frame(v[theme], theme));
    out.append(col);
  }
  const i = D.repos.indexOf(r);
  document.getElementById('prev').disabled = i === 0;
  document.getElementById('next').disabled = i === D.repos.length - 1;
  history.replaceState(null, '', '#' + new URLSearchParams(s));
}
function step(n) { const i = D.repos.findIndex(x => x.name === s.repo) + n; if (D.repos[i]) { s.repo = D.repos[i].name; show(); scrollTo(0, 0); } }
sel.onchange = () => { s.repo = sel.value; show(); };
document.getElementById('prev').onclick = () => step(-1);
document.getElementById('next').onclick = () => step(1);
for (const [id, key] of [['theme', 'theme'], ['ver', 'ver'], ['width', 'width']])
  document.getElementById(id).onclick = e => { if (e.target.dataset.v) { s[key] = e.target.dataset.v; show(); } };
addEventListener('keydown', e => {
  if (e.target.tagName === 'SELECT') return;
  if (e.key === 'ArrowLeft') step(-1);
  if (e.key === 'ArrowRight') step(1);
  if (e.key === 't') { s.theme = {light: 'dark', dark: 'both', both: 'light'}[s.theme]; show(); }
});
show();
</script></body></html>
"#;
