use crate::process::cached_regex;
use crate::readme::html_escape;
use crate::types::{GuardError, Result, ReviewDecision};
use fancy_regex::Regex;
use jiff::ZonedDateTime;
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::OnceLock;

pub fn review_body(content: &str) -> Result<String> {
    static HTML_TAG_RE: OnceLock<std::result::Result<Regex, String>> = OnceLock::new();
    static BODY_RE: OnceLock<std::result::Result<Regex, String>> = OnceLock::new();
    static STRIP_TAGS_RE: OnceLock<std::result::Result<Regex, String>> = OnceLock::new();
    let html_tag = cached_regex(&HTML_TAG_RE, r"(?i)<html\b")?;
    let body_re = cached_regex(&BODY_RE, r"(?is)<body\b[^>]*>(.*?)</body\s*>")?;
    let strip_tags = cached_regex(&STRIP_TAGS_RE, r"(?s)<[^>]+>")?;

    if !html_tag.is_match(content).unwrap_or(false) {
        return Err(GuardError::new(
            "The review must be a complete HTML document with a nonempty body.",
        ));
    }
    let body = body_re
        .captures(content)
        .ok()
        .flatten()
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().to_string())
        .ok_or_else(|| {
            GuardError::new("The review must be a complete HTML document with a nonempty body.")
        })?;
    let plain = strip_tags.replace_all(&body, "");
    if plain.trim().is_empty() {
        return Err(GuardError::new(
            "The review must be a complete HTML document with a nonempty body.",
        ));
    }
    Ok(body)
}

pub fn render(
    audit: &Value,
    review: Option<&str>,
    decision: Option<ReviewDecision>,
) -> Result<String> {
    let github = &audit["github"];
    let name = html_escape(github["full_name"].as_str().unwrap_or(""));
    let head = html_escape(audit["head"].as_str().unwrap_or(""));
    let findings = audit["findings"]
        .as_array()
        .map(|a| a.as_slice())
        .unwrap_or(&[]);

    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for item in findings {
        if let Some(rule) = item["rule"].as_str() {
            *counts.entry(rule).or_insert(0) += 1;
        }
    }
    let count_text = if counts.is_empty() {
        "No automated findings".to_string()
    } else {
        counts
            .iter()
            .map(|(k, v)| format!("{v} {}", html_escape(k)))
            .collect::<Vec<_>>()
            .join(", ")
    };

    let local_only = audit["scope"].as_str() == Some("local");
    let has_findings = !findings.is_empty();
    let status = match (local_only, has_findings, decision) {
        (true, true, _) | (true, false, Some(ReviewDecision::Blocked)) => "Local review blocked",
        (true, false, Some(ReviewDecision::Ready)) => "Local review ready",
        (true, false, None) => "Local code review required",
        (false, true, _) | (false, false, Some(ReviewDecision::Blocked)) => "Blocked",
        (false, false, Some(ReviewDecision::Ready)) => "Ready",
        (false, false, None) => "Code review required",
    };

    let visibility = if local_only {
        "Local source only. GitHub audit required.".to_string()
    } else if github["private"].as_bool() == Some(true) {
        "Repository stays private.".to_string()
    } else {
        "Repository stays public.".to_string()
    };

    let coverage = if local_only {
        "The audit covers local Git history only. GitHub content, remote refs, logs and artifacts were not checked."
    } else {
        "The audit covers fetched history and accessible GitHub text, retained Actions logs and artifacts."
    };

    let timestamp = ZonedDateTime::now()
        .strftime("%Y-%m-%d %H:%M %Z")
        .to_string();

    let mut rows = String::new();
    for item in findings {
        rows.push_str("<tr><td>");
        rows.push_str(&html_escape(item["rule"].as_str().unwrap_or("")));
        rows.push_str("</td><td>");
        rows.push_str(&html_escape(item["path"].as_str().unwrap_or("")));
        rows.push_str("</td><td>");
        rows.push_str(&html_escape(&item["line"].to_string()));
        rows.push_str("</td><td><code>");
        rows.push_str(&html_escape(item["commit"].as_str().unwrap_or("")));
        rows.push_str("</code></td></tr>");
    }

    let mut media = String::new();
    if let Some(items) = audit["media_to_review"].as_array() {
        for item in items {
            let path = html_escape(item["path"].as_str().unwrap_or(""));
            let obj = html_escape(item["object"].as_str().unwrap_or(""));
            let commit_str = item["commit"].as_str().unwrap_or("");
            media.push_str(&format!("<li><code>{path}</code> · <code>{obj}</code>"));
            if !commit_str.is_empty() {
                let short = &commit_str[..commit_str.len().min(12)];
                media.push_str(&format!(" · <code>{}</code>", html_escape(short)));
            }
            media.push_str("</li>");
        }
    }

    let mut manual = String::new();
    if let Some(items) = audit["manual_surfaces"].as_array() {
        for item in items {
            if let Some(s) = item.as_str() {
                manual.push_str(&format!("<li>{}</li>", html_escape(s)));
            }
        }
    }

    let guide = match audit["review_guide"].as_str() {
        Some(g) if !g.is_empty() => format!(
            "<p><a href=\"{}\">Release review criteria</a></p>",
            html_escape(g)
        ),
        _ => String::new(),
    };

    let mut metadata = String::new();
    if !local_only && github.get("description").is_some() {
        let desc = github["description"]
            .as_str()
            .filter(|s| !s.is_empty())
            .unwrap_or("Missing description");
        let topics_joined = github["topics"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "No topics".to_string());
        let homepage = github["homepage"]
            .as_str()
            .filter(|s| !s.is_empty())
            .unwrap_or("Not set (optional)");
        let actions = match github["actions_enabled"].as_bool() {
            Some(true) => "Enabled",
            Some(false) => "Disabled",
            None => "Not checked",
        };
        let fields = [
            ("Description", desc.to_string()),
            ("Topics", topics_joined),
            ("Website", homepage.to_string()),
            ("GitHub Actions", actions.to_string()),
        ];
        let mut metadata_rows = String::new();
        for (label, value) in fields {
            metadata_rows.push_str(&format!(
                "<tr><th scope=\"row\">{label}</th><td>{}</td></tr>",
                html_escape(&value)
            ));
        }
        metadata = format!(
            "<details><summary>GitHub metadata</summary><table>{metadata_rows}</table><p>Review the description and topics for purpose and accuracy. A website is optional. Check any supplied link.</p></details>"
        );
    }

    let mut configuration = String::new();
    if let Some(settings) = audit["configuration"].as_array() {
        let mut setting_rows = String::new();
        for item in settings {
            let kind = html_escape(item["kind"].as_str().unwrap_or(""));
            let val = html_escape(item["value"].as_str().unwrap_or(""));
            let loc = html_escape(&format!(
                "{}:{}",
                item["path"].as_str().unwrap_or(""),
                item["line"]
            ));
            let cnt = html_escape(&item["count"].to_string());
            setting_rows.push_str(&format!(
                "<tr><td>{kind}</td><td><code>{val}</code></td><td>{loc}</td><td>{cnt}</td></tr>"
            ));
        }
        configuration = format!(
            "<details><summary>Configuration review · {} values</summary><p class=\"muted\">Hardcoded paths, hosts, identities, commands, constants and tunable numbers in the current tree. Tests and fixtures are excluded. For each value, decide: keep, infer, configure or document.</p><div class=\"scroll\"><table><thead><tr><th>Kind</th><th>Value</th><th>First location</th><th>Uses</th></tr></thead><tbody>{setting_rows}</tbody></table></div></details>",
            settings.len()
        );
    }

    let analysis = match review {
        Some(r) => format!(
            "<section aria-label=\"Code review\">{}</section>",
            review_body(r)?
        ),
        None => "<p>The code and content review is pending. Automated checks do not approve a public release.</p>".to_string(),
    };

    let snapshot = html_escape(audit["snapshot"].as_str().unwrap_or(""));
    let policy_hash = html_escape(audit["policy_hash"].as_str().unwrap_or(""));

    Ok(format!(
        r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="light"><title>{name} · Public release review</title>
<style>
*{{box-sizing:border-box}}body{{margin:0;background:#f5f6f8;color:#192331;font:15px/1.55 system-ui,sans-serif}}
main{{max-width:980px;margin:32px auto;padding:24px;background:white;border:1px solid #dce1e8;border-radius:12px}}
h1{{font-size:27px;margin:0}}h2{{font-size:20px;margin:22px 0 8px}}h3{{font-size:16px}}p{{margin:10px 0}}
a{{color:#1559a8}}code{{font:12px/1.5 ui-monospace,monospace;overflow-wrap:anywhere}}
.status{{display:inline-block;padding:3px 10px;border:1px solid #dabf8b;border-radius:6px;background:#fff5db;font-weight:650}}
.muted{{color:#566476}}details{{margin:12px 0;border:1px solid #dce1e8;border-radius:7px;padding:10px 13px}}
summary{{cursor:pointer;font-weight:600}}.scroll{{overflow-x:auto}}table{{width:100%;border-collapse:collapse;font-size:13px}}
td,th{{padding:7px;text-align:left;border-bottom:1px solid #e5e8ed;vertical-align:top}}li{{margin:7px 0}}
@media(max-width:640px){{main{{margin:0;border:0;border-radius:0;padding:18px}}h1{{font-size:23px}}}}
</style></head><body><main>
<h1>{name}</h1><h2>Update · {timestamp}</h2>
<p><span class="status">{status}</span> · {visibility}</p>
<p>This report records checks. The user's release decision is a separate step.</p>
<p>{} automated findings. {count_text}.</p>
{analysis}
{metadata}
{configuration}
<details><summary>Automated checks · {} findings</summary>
<p class="muted">Matched values are omitted. Paths, line numbers and commits identify each source.</p>
<div class="scroll"><table><thead><tr><th>Rule</th><th>Source</th><th>Line</th><th>Commit</th></tr></thead><tbody>{rows}</tbody></table></div></details>
<details><summary>Manual checks and historical media</summary>{guide}<ul>{manual}</ul><ul>{media}</ul></details>
<details><summary>Audit evidence</summary><p>Revision: <code>{head}</code></p>
<p>Snapshot: <code>{snapshot}</code></p><p>Policy: <code>{policy_hash}</code></p>
<p>{coverage}
The recorded review states the tests and content checks. A later code or policy change requires a new audit.</p></details>
</main></body></html>"#,
        findings.len(),
        findings.len()
    ))
}
