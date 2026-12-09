use crate::process::{
    BETTERLEAKS_VERSION, approvals_dir, cli_path, config_dir, examples_dir, home_dir,
    is_executable, load_json, run, sha256_hex, shell_join, skill_dir,
};
use crate::types::{Finding, GuardError, Result, ScanMode};
use flate2::read::GzDecoder;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::Read;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use tar::Archive;
use tempfile::Builder;

const HASHES: &[(&str, &str, &str, &str)] = &[
    (
        "linux",
        "x86_64",
        "linux_x64",
        "f8b185a39ffcece2a1ca82bf3a4e7435cd81963ffd16b7a9128daf75f35f6de7",
    ),
    (
        "linux",
        "aarch64",
        "linux_arm64",
        "1d39116e0a58dc94574715e2aa12a2dbd5062f193eee3fec011fef6ba06bd13b",
    ),
    (
        "macos",
        "aarch64",
        "darwin_arm64",
        "83dd7eaab13d44a1e8e347a17064cdef153a1478db473276d41b38d55613d3f2",
    ),
    (
        "macos",
        "x86_64",
        "darwin_x64",
        "68dfd83458d9e7f90663daa7a81c7f944083b170dae82e4f5f8d0581ed519ef1",
    ),
];

#[derive(Debug, Deserialize)]
struct BetterleaksItem {
    #[serde(rename = "RuleID")]
    rule_id: String,
    #[serde(rename = "File", default)]
    file: String,
    #[serde(rename = "Secret", default)]
    secret: String,
    #[serde(rename = "StartLine", default)]
    start_line: usize,
    #[serde(rename = "Commit", default)]
    commit: String,
}

pub fn binary() -> Result<PathBuf> {
    let item = env::var("REPO_GUARD_BINARY")
        .ok()
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            home_dir().join(format!(
                ".local/share/repo-guard/betterleaks-{BETTERLEAKS_VERSION}"
            ))
        });
    if !item.is_file() || !is_executable(&item) {
        return Err(GuardError::new(
            "Betterleaks is missing. Run repo-guard install.",
        ));
    }
    Ok(item)
}

pub fn scanner(
    repo: Option<&Path>,
    mode: ScanMode,
    revisions: Option<&[String]>,
    data: Option<&[u8]>,
    label: &str,
) -> Result<Vec<Finding>> {
    let tmp = Builder::new().prefix("repo-guard-scan-").tempdir()?;
    let report = tmp.path().join("findings.json");
    let bin = binary()?;
    let cfg_dir = config_dir();
    let mut command = vec![
        bin.to_string_lossy().to_string(),
        if data.is_some() { "stdin" } else { "git" }.to_string(),
        "--no-banner".to_string(),
        "--ignore-gitleaks-allow".to_string(),
        "--validation=false".to_string(),
        "--config".to_string(),
        cfg_dir
            .join("betterleaks.toml")
            .to_string_lossy()
            .to_string(),
        "--gitleaks-ignore-path".to_string(),
        cfg_dir.to_string_lossy().to_string(),
        "--report-format".to_string(),
        "json".to_string(),
        "--report-path".to_string(),
        report.to_string_lossy().to_string(),
    ];
    if data.is_none() {
        match mode {
            ScanMode::Staged => {
                command.push("--pre-commit".to_string());
                command.push("--staged".to_string());
            }
            ScanMode::History | ScanMode::Tracked => {
                let default_revs = vec![
                    "--all".to_string(),
                    "--full-history".to_string(),
                    "-m".to_string(),
                ];
                let revs = revisions.unwrap_or(&default_revs);
                command.push(format!("--log-opts={}", shell_join(revs)));
            }
        }
    }
    let result = run(&command, repo, data, &[0, 1], None)?;
    if !report.is_file() {
        return Err(GuardError::new("Betterleaks did not write its result."));
    }
    let raw_text = fs::read_to_string(&report)?;
    let raw: Vec<BetterleaksItem> = serde_json::from_str(&raw_text)?;
    if result.status.code() == Some(1) && raw.is_empty() {
        return Err(GuardError::new(
            "Betterleaks returned a failure without findings.",
        ));
    }
    let exceptions: BTreeMap<String, serde_json::Value> = if let Some(r) = repo {
        load_json(&approvals_dir(r)?.join("scanner-exceptions.json"))?.unwrap_or_default()
    } else {
        BTreeMap::new()
    };
    let mut output = Vec::new();
    for item in raw {
        let name = if data.is_some() {
            label.to_string()
        } else {
            item.file
        };
        let key = format!("{}\0{}\0{}", item.rule_id, name, item.secret);
        let fingerprint = sha256_hex(key.as_bytes());
        if exceptions.contains_key(&fingerprint) {
            continue;
        }
        output.push(
            Finding::new(item.rule_id, name, item.start_line, item.commit)
                .with_fingerprint(fingerprint),
        );
    }
    Ok(output)
}

pub fn install(skill_dirs: Option<Vec<PathBuf>>) -> Result<()> {
    let target = home_dir().join(format!(
        ".local/share/repo-guard/betterleaks-{BETTERLEAKS_VERSION}"
    ));
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)?;
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    }
    if !target.exists() {
        let selected = HASHES
            .iter()
            .find(|(os, arch, _, _)| *os == env::consts::OS && *arch == env::consts::ARCH)
            .ok_or_else(|| GuardError::new("No pinned binary for this platform."))?;
        let (_, _, archive_name, expected) = *selected;
        let url = format!(
            "https://github.com/betterleaks/betterleaks/releases/download/v{BETTERLEAKS_VERSION}/betterleaks_{BETTERLEAKS_VERSION}_{archive_name}.tar.gz"
        );
        let download = run(
            &[
                "curl".to_string(),
                "-fsSL".to_string(),
                "--max-time".to_string(),
                "60".to_string(),
                url,
            ],
            None,
            None,
            &[0],
            None,
        )?
        .stdout;
        if sha256_hex(&download) != expected {
            return Err(GuardError::new(
                "Betterleaks download checksum does not match the pinned checksum.",
            ));
        }
        let decoder = GzDecoder::new(&download[..]);
        let mut archive = Archive::new(decoder);
        let mut payload = None;
        for entry in archive.entries()? {
            let mut entry = entry?;
            let path = entry.path()?;
            if entry.header().entry_type().is_file()
                && path.file_name().and_then(|s| s.to_str()) == Some("betterleaks")
            {
                let mut buf = Vec::new();
                entry.read_to_end(&mut buf)?;
                payload = Some(buf);
                break;
            }
        }
        let payload = payload
            .ok_or_else(|| GuardError::new("Betterleaks archive did not contain the binary."))?;
        fs::write(&target, payload)?;
        fs::set_permissions(&target, fs::Permissions::from_mode(0o700))?;
    }
    let actual_out = run(
        &[target.to_string_lossy().to_string(), "version".to_string()],
        None,
        None,
        &[0],
        None,
    )?
    .stdout;
    let actual = String::from_utf8_lossy(&actual_out).trim().to_string();
    if actual != BETTERLEAKS_VERSION {
        return Err(GuardError::new(
            "Installed Betterleaks version does not match the pinned version.",
        ));
    }

    let dirs = match skill_dirs {
        Some(d) => d,
        None => [
            home_dir().join(".claude/skills"),
            home_dir().join(".codex/skills"),
        ]
        .into_iter()
        .filter(|p| p.is_dir())
        .collect(),
    };
    let mut links = vec![(home_dir().join(".local/bin/repo-guard"), cli_path())];
    for dir in dirs {
        links.push((dir.join("public-repo"), skill_dir()));
    }
    for (link, source) in &links {
        if let Some(parent) = link.parent() {
            fs::create_dir_all(parent)?;
        }
        if link.symlink_metadata().is_ok() {
            let resolved_link = link.canonicalize().ok();
            let resolved_src = source.canonicalize().ok();
            if link.is_symlink() && resolved_link == resolved_src {
                continue;
            }
            return Err(GuardError::new(format!(
                "Installation path is in use: {}",
                link.display()
            )));
        }
        symlink(source, link)?;
    }

    let cfg = config_dir();
    fs::create_dir_all(&cfg)?;
    let _ = fs::set_permissions(&cfg, fs::Permissions::from_mode(0o700));
    let ex_dir = examples_dir();
    if ex_dir.is_dir() {
        let mut examples: Vec<PathBuf> = fs::read_dir(&ex_dir)?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("toml"))
            .collect();
        examples.sort();
        for example in examples {
            let Some(name) = example.file_name() else {
                continue;
            };
            let dest = cfg.join(name);
            if !dest.exists() {
                fs::copy(&example, &dest)?;
                fs::set_permissions(&dest, fs::Permissions::from_mode(0o600))?;
                let extra = if name == "policy.toml" {
                    " Add your private names before use."
                } else {
                    ""
                };
                println!("Created {} from the example.{extra}", dest.display());
            }
        }
    }
    println!("Installed repo-guard and Betterleaks {BETTERLEAKS_VERSION}.");
    for (link, _) in links.iter().skip(1) {
        println!("Linked the public-repo skill at {}.", link.display());
    }
    Ok(())
}
