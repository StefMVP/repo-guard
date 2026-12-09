use crate::audit;
use crate::check::{check, check_texts, deduplicate_findings, emit, hook};
use crate::gh::{gh_wrapper, linked_gists};
use crate::plugins::run_plugins;
use crate::policy::scoped_policy;
use crate::process::{approvals_dir, git, real_gh, repo_profile, repo_root, state_dir};
use crate::readme::{preview, readme_check};
use crate::scanner::install;
use crate::types::{HookEvent, Profile, Result, ReviewDecision, ScanMode};
use clap::{Parser, Subcommand};
use serde_json::json;
use std::env;
use std::fs;
use std::io::{self, Read};
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(
    name = "repo-guard",
    version,
    about = "Local checks and an explicit private-to-public release gate."
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    Install {
        #[arg(long = "skills-dir")]
        skills_dir: Vec<PathBuf>,
    },
    CheckText {
        #[arg(default_value = "-")]
        files: Vec<String>,
        #[arg(long, value_enum, default_value_t = Profile::Candidate)]
        profile: Profile,
        #[arg(long)]
        target: Option<String>,
        #[arg(long)]
        linked_gists: bool,
    },
    ReadmePreview {
        #[arg(long, required = true)]
        repo: Vec<PathBuf>,
        #[arg(long, required = true)]
        output: PathBuf,
    },
    ReadmeCheck {
        #[arg(long)]
        repo: Option<PathBuf>,
        #[arg(long)]
        json: bool,
        #[arg(long)]
        strict_public: bool,
    },
    FileHistory {
        #[arg(long)]
        repo: Option<PathBuf>,
        #[arg(long, default_value = "HEAD")]
        revision: String,
        #[arg(long, required = true)]
        upstream: String,
        #[arg(required = true)]
        paths: Vec<String>,
    },
    Init {
        #[arg(long)]
        repo: Option<PathBuf>,
        #[arg(long, required = true)]
        target: String,
    },
    Enable {
        #[arg(long)]
        repo: Option<PathBuf>,
        #[arg(long, value_enum, default_value_t = Profile::Candidate)]
        profile: Profile,
        #[arg(long)]
        allow_private: bool,
        #[arg(long = "global")]
        global_hooks: bool,
    },
    Check {
        #[arg(long)]
        repo: Option<PathBuf>,
        #[arg(long, value_enum, default_value_t = ScanMode::Staged)]
        mode: ScanMode,
        #[arg(long)]
        json: bool,
        #[arg(long)]
        strict_public: bool,
    },
    Hook {
        #[arg(long)]
        repo: Option<PathBuf>,
        #[arg(value_enum)]
        event: HookEvent,
        arguments: Vec<String>,
    },
    PreparePublic {
        #[arg(long)]
        repo: Option<PathBuf>,
        #[arg(long)]
        local_only: bool,
        #[arg(long)]
        target: Option<String>,
        #[arg(long)]
        json: bool,
        #[arg(long)]
        strict_public: bool,
    },
    Review {
        #[arg(long)]
        repo: Option<PathBuf>,
        #[arg(long, value_enum, required = true)]
        decision: ReviewDecision,
        #[arg(long, required = true)]
        report: PathBuf,
    },
    Publish {
        #[arg(long)]
        repo: Option<PathBuf>,
        #[arg(long)]
        confirm: Option<String>,
        #[arg(long)]
        promote: bool,
        #[arg(long)]
        archive: Option<PathBuf>,
    },
    CleanHistory {
        #[arg(long)]
        repo: Option<PathBuf>,
        #[arg(long, required = true)]
        destination: PathBuf,
        #[arg(long, required = true)]
        confirm: String,
    },
    Status {
        #[arg(long)]
        repo: Option<PathBuf>,
    },
    ApproveBinary {
        #[arg(long)]
        repo: Option<PathBuf>,
        #[arg(required = true)]
        files: Vec<PathBuf>,
        #[arg(long, required = true)]
        note: String,
    },
    ApproveFinding {
        #[arg(long)]
        repo: Option<PathBuf>,
        #[arg(long, required = true)]
        fingerprint: String,
        #[arg(long, required = true)]
        note: String,
    },
    #[command(hide = true, name = "gh-wrapper")]
    GhWrapper {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
}

fn resolve_repo(opt: Option<PathBuf>) -> Result<PathBuf> {
    let dir = match opt {
        Some(p) => p,
        None => env::current_dir()?,
    };
    let root = repo_root(&dir)?;
    // Move approvals from the old per-clone key to the shared key on any use
    // of the repository, so other clones and land mirrors see them. The
    // commands that read approvals call this again and report any error.
    let _ = approvals_dir(&root);
    Ok(root)
}

pub fn run_from_env() -> i32 {
    let cli = Cli::parse();
    if let Commands::GhWrapper { args } = cli.command {
        return gh_wrapper(&args);
    }
    match dispatch(cli.command) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("repo-guard: {err}");
            2
        }
    }
}

fn dispatch(command: Commands) -> Result<i32> {
    match command {
        Commands::Install { skills_dir } => {
            let dirs = if skills_dir.is_empty() {
                None
            } else {
                Some(skills_dir)
            };
            install(dirs)?;
            Ok(0)
        }
        Commands::CheckText {
            files,
            profile,
            target,
            linked_gists: check_gists,
        } => {
            let config = scoped_policy(None, target.as_deref())?;
            let mut contents = Vec::new();
            for name in files {
                if name == "-" {
                    let mut buf = Vec::new();
                    io::stdin().read_to_end(&mut buf)?;
                    contents.push(("stdin".to_string(), buf));
                } else {
                    contents.push((name.clone(), fs::read(&name)?));
                }
            }
            if check_gists {
                contents.extend(linked_gists(&contents, &real_gh()?)?);
            }
            let findings = check_texts(&contents, profile, &config)?;
            Ok(i32::from(emit(
                &findings,
                "Use prepare-public for the full local audit.",
            )))
        }
        Commands::ReadmePreview { repo, output } => {
            let res = preview(&repo, &output, &real_gh()?)?;
            println!("{}", serde_json::to_string_pretty(&res)?);
            Ok(0)
        }
        Commands::ReadmeCheck {
            repo,
            json: as_json,
            strict_public,
        } => {
            let root = resolve_repo(repo)?;
            let mut findings = readme_check(&root, strict_public)?;
            let readme_files: Vec<String> = fs::read_dir(&root)?
                .filter_map(|e| e.ok())
                .filter(|e| e.path().is_file())
                .filter_map(|e| e.file_name().to_str().map(|s| s.to_string()))
                .filter(|n| n.to_lowercase().starts_with("readme"))
                .collect();
            let (_, plugin_findings) = run_plugins(&root, "readme", &readme_files, strict_public)?;
            findings.extend(plugin_findings);
            findings = deduplicate_findings(findings);
            if as_json {
                println!("{}", serde_json::to_string_pretty(&findings)?);
                return Ok(i32::from(!findings.is_empty()));
            }
            Ok(i32::from(emit(
                &findings,
                "Use readme-check --json for full details.",
            )))
        }
        Commands::Enable {
            repo,
            profile,
            allow_private,
            global_hooks,
        } => {
            if global_hooks {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&audit::enable_global()?)?
                );
                return Ok(0);
            }
            let root = resolve_repo(repo)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&audit::enable(&root, profile, allow_private)?)?
            );
            Ok(0)
        }
        Commands::FileHistory {
            repo,
            revision,
            upstream,
            paths,
        } => {
            let root = resolve_repo(repo)?;
            let (res, any_unknown) = audit::file_history(&root, &revision, &upstream, &paths)?;
            println!("{}", serde_json::to_string_pretty(&res)?);
            Ok(i32::from(any_unknown))
        }
        Commands::Init { repo, target } => {
            let root = resolve_repo(repo)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&audit::init_repo(&root, &target)?)?
            );
            Ok(0)
        }
        Commands::Check {
            repo,
            mode,
            json: as_json,
            strict_public,
        } => {
            let root = resolve_repo(repo)?;
            let mut findings = check(&root, mode, None, None)?;
            let hook_files: Vec<String> = match mode {
                ScanMode::Staged => git(
                    &root,
                    &[
                        "diff",
                        "--cached",
                        "--name-only",
                        "--diff-filter=ACMRT",
                        "-z",
                    ],
                )?
                .split(|&b| b == 0)
                .filter(|b| !b.is_empty())
                .map(|b| String::from_utf8_lossy(b).to_string())
                .collect(),
                ScanMode::Tracked | ScanMode::History => git(&root, &["ls-files", "-z"])?
                    .split(|&b| b == 0)
                    .filter(|b| !b.is_empty())
                    .map(|b| String::from_utf8_lossy(b).to_string())
                    .collect(),
            };
            let (_, plugin_findings) =
                run_plugins(&root, mode.as_str(), &hook_files, strict_public)?;
            findings.extend(plugin_findings);
            findings = deduplicate_findings(findings);
            if as_json {
                println!("{}", serde_json::to_string_pretty(&findings)?);
                return Ok(i32::from(!findings.is_empty()));
            }
            Ok(i32::from(emit(
                &findings,
                "Use prepare-public for the full local audit.",
            )))
        }
        Commands::Hook {
            repo,
            event,
            arguments,
        } => {
            let root = resolve_repo(repo)?;
            let mut stdin_bytes = Vec::new();
            if matches!(event, HookEvent::PrePush) {
                io::stdin().read_to_end(&mut stdin_bytes)?;
            }
            let findings = hook(&root, event, &arguments, &stdin_bytes)?;
            Ok(i32::from(emit(
                &findings,
                "Use prepare-public for the full local audit.",
            )))
        }
        Commands::PreparePublic {
            repo,
            local_only,
            target,
            json: as_json,
            strict_public,
        } => {
            let root = resolve_repo(repo)?;
            let mut result = audit::prepare(&root, local_only, target.as_deref())?;
            let files: Vec<String> = git(&root, &["ls-files", "-z"])?
                .split(|&b| b == 0)
                .filter(|b| !b.is_empty())
                .map(|b| String::from_utf8_lossy(b).to_string())
                .collect();
            let (_, plugin_findings) = run_plugins(&root, "audit", &files, strict_public)?;
            if !plugin_findings.is_empty()
                && let Some(arr) = result["findings"].as_array_mut()
            {
                for pf in plugin_findings {
                    arr.push(serde_json::to_value(pf)?);
                }
            }
            let findings: Vec<crate::types::Finding> =
                serde_json::from_value(result["findings"].clone()).unwrap_or_default();
            if as_json {
                let summary = json!({
                    "findings": result["findings"],
                    "audit_path": state_dir(&root)?.join("audit.json").to_string_lossy(),
                    "report_path": result["report_path"],
                    "snapshot": result["snapshot"],
                    "profile": repo_profile(&root)?.as_str(),
                });
                println!("{}", serde_json::to_string_pretty(&summary)?);
                return Ok(i32::from(!findings.is_empty()));
            }
            let rp = result["report_path"].as_str().unwrap_or("");
            emit(&findings, &format!("See {rp} for all findings."));
            println!(
                "Code and content review required. Audit: {}",
                state_dir(&root)?.join("audit.json").display()
            );
            println!("HTML report: {rp}");
            println!("Preparation stops at local review. Wait for the user's release decision.");
            Ok(i32::from(!findings.is_empty()))
        }
        Commands::Review {
            repo,
            decision,
            report,
        } => {
            let root = resolve_repo(repo)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&audit::review(&root, decision, &report)?)?
            );
            Ok(0)
        }
        Commands::Publish {
            repo,
            confirm,
            promote,
            archive,
        } => {
            let root = resolve_repo(repo)?;
            audit::publish(&root, confirm.as_deref(), promote, archive.as_deref())?;
            Ok(0)
        }
        Commands::CleanHistory {
            repo,
            destination,
            confirm,
        } => {
            let root = resolve_repo(repo)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&audit::clean_history(
                    &root,
                    &destination,
                    &confirm
                )?)?
            );
            Ok(0)
        }
        Commands::Status { repo } => {
            let root = resolve_repo(repo)?;
            println!("{}", serde_json::to_string_pretty(&audit::status(&root)?)?);
            Ok(0)
        }
        Commands::ApproveBinary { repo, files, note } => {
            let root = resolve_repo(repo)?;
            let _ = audit::approve_binary(&root, &files, &note)?;
            Ok(0)
        }
        Commands::ApproveFinding {
            repo,
            fingerprint,
            note,
        } => {
            let root = resolve_repo(repo)?;
            let _ = audit::approve_finding(&root, &fingerprint, &note)?;
            Ok(0)
        }
        Commands::GhWrapper { args } => Ok(gh_wrapper(&args)),
    }
}
