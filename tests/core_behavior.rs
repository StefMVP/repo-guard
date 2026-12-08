//! Real compiled-binary integration tests for core repo-guard checks, approvals, history, and previews.
//! Zero mocks: spawns the compiled Rust binary against real temp Git repositories.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use serde_json::Value;
use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use tempfile::TempDir;

const TEST_POLICY: &str = r#"version = 1
private_terms = ["Northwind"]
private_words = ["Falcon"]
private_domains = ["northwind.internal"]
private_emails = ["owner@northwind.example"]
private_repo_owner = "example-owner"
personal_path_patterns = [
  '''(?<![\w./\\])(?:file://)?/(?:home|Users)/(?!<|\$|YOUR_|your-|(?:example|user|runner)(?=[/\s"'<>]|$))[^/\s"'<>]+(?:/|(?=[\s"'<>]|$))''',
  '(?i)(?:[a-z]:[\\/]|/mnt/[a-z]/)Users[\\/](?!<|\$|YOUR_|example[\\/]|user[\\/]|runner(?:admin)?[\\/])[^\\/\s"<>]+[\\/]',
]

[public_terms]
"example-owner/northwind-app" = ["Northwind"]
"#;

const TEST_BETTERLEAKS: &str = "[extend]\nuseDefault = true\n";

struct Harness {
    _tmp: TempDir,
    config_dir: PathBuf,
    state_dir: PathBuf,
    rust_bin: PathBuf,
}

impl Harness {
    fn new() -> Self {
        let tmp = TempDir::new().expect("tempdir");
        let config_dir = tmp.path().join("config");
        fs::create_dir_all(&config_dir).unwrap();
        fs::write(config_dir.join("policy.toml"), TEST_POLICY).unwrap();
        fs::write(config_dir.join("betterleaks.toml"), TEST_BETTERLEAKS).unwrap();

        let state_dir = tmp.path().join("state-rust");
        fs::create_dir_all(&state_dir).unwrap();

        Self {
            _tmp: tmp,
            config_dir,
            state_dir,
            rust_bin: PathBuf::from(env!("CARGO_BIN_EXE_repo-guard")),
        }
    }

    fn make_repo(&self, name: &str, profile: &str) -> PathBuf {
        let dir = self._tmp.path().join(name);
        fs::create_dir_all(&dir).unwrap();
        self.git(&dir, &["init", "-q", "--initial-branch=main"]);
        self.git(&dir, &["config", "user.name", "Example"]);
        self.git(&dir, &["config", "user.email", "example@example.invalid"]);
        self.git(&dir, &["config", "commit.gpgsign", "false"]);
        self.git(&dir, &["config", "repoGuard.profile", profile]);
        dir
    }

    fn git(&self, repo: &Path, args: &[&str]) -> String {
        let out = Command::new("git")
            .current_dir(repo)
            .args(args)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .output()
            .expect("git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    fn stage(&self, repo: &Path, rel: &str, content: &[u8]) {
        let path = repo.join(rel);
        if let Some(p) = path.parent() {
            fs::create_dir_all(p).unwrap();
        }
        fs::write(&path, content).unwrap();
        self.git(repo, &["add", "--", rel]);
    }

    fn commit(&self, repo: &Path, msg: &str) {
        self.git(
            repo,
            &["-c", "core.hooksPath=/dev/null", "commit", "-qm", msg],
        );
    }

    fn run_rust(
        &self,
        args: &[&str],
        stdin_data: Option<&[u8]>,
        extra_env: &[(&str, &str)],
    ) -> Output {
        let mut cmd = Command::new(&self.rust_bin);
        cmd.args(args)
            .env("REPO_GUARD_CONFIG", &self.config_dir)
            .env("REPO_GUARD_STATE", &self.state_dir)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        if stdin_data.is_some() {
            cmd.stdin(Stdio::piped());
        } else {
            cmd.stdin(Stdio::null());
        }
        let mut child = cmd.spawn().expect("spawn rust repo-guard");
        if let Some(bytes) = stdin_data {
            use std::io::Write;
            child.stdin.take().unwrap().write_all(bytes).unwrap();
        }
        child.wait_with_output().expect("wait rust")
    }
}

fn finding_tuples(stdout: &[u8]) -> BTreeSet<(String, String, u64, String, Option<String>)> {
    let val: Value = serde_json::from_slice(stdout)
        .unwrap_or_else(|e| panic!("invalid json: {e}\n{}", String::from_utf8_lossy(stdout)));
    let arr = val.as_array().expect("findings array");
    arr.iter()
        .map(|item| {
            (
                item["rule"].as_str().unwrap_or("").to_string(),
                item["path"].as_str().unwrap_or("").to_string(),
                item["line"].as_u64().unwrap_or(0),
                item["commit"].as_str().unwrap_or("").to_string(),
                item.get("fingerprint")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string()),
            )
        })
        .collect()
}

#[test]
fn staged_credentials_privacy_paths_binaries_and_approvals() {
    let h = Harness::new();
    let repo = h.make_repo("staged-corpus", "candidate");

    let fake_token = format!("ghp_{}", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8");
    let home_bad = format!("{}/alice/project", "/home");
    let wt_bad = format!("{}/secret-task/app.py", ".worktrees");
    let ts_bad = format!("box1.tail9999.{}", "ts.net");
    h.stage(
        &repo,
        "app.py",
        format!(
            "TOKEN = \"{fake_token}\"\n\
             BRAND = \"NorthwindCloud\"\n\
             WORD = \"FalconBot\"\n\
             OK_WORD = \"falconry\"\n\
             HOME_BAD = \"{home_bad}\"\n\
             HOME_OK = \"/home/example/project\"\n\
             RUNNER_OK = \"/home/runner/work\"\n\
             WT_BAD = \"{wt_bad}\"\n\
             WT_OK = \".worktrees/example-demo/app.py\"\n\
             TS_BAD = \"{ts_bad}\"\n\
             TS_OK = \"Tailscale\"\n"
        )
        .as_bytes(),
    );
    h.stage(&repo, ".env", b"KEY=val\n");
    h.stage(&repo, ".env.example", b"KEY=placeholder\n");
    h.stage(&repo, "blob.bin", b"\x00\x01\x02\x03binary");

    let repo_s = repo.to_string_lossy().to_string();
    let args = ["check", "--repo", &repo_s, "--mode", "staged", "--json"];
    let rust = h.run_rust(&args, None, &[]);
    assert_eq!(rust.status.code(), Some(1));

    let findings = finding_tuples(&rust.stdout);
    let rules: BTreeSet<&str> = findings.iter().map(|(r, _, _, _, _)| r.as_str()).collect();
    for expected in [
        "private-name",
        "personal-path",
        "worktree-path",
        "private-domain",
        "sensitive-filename",
        "binary-review",
    ] {
        assert!(
            rules.contains(expected),
            "missing rule {expected}; got {rules:?}"
        );
    }
    let cred_fp = findings
        .iter()
        .find(|(rule, _, _, _, fp)| rule.contains("github") && fp.is_some())
        .and_then(|(_, _, _, _, fp)| fp.clone())
        .expect("github credential finding with fingerprint");

    let bin_args = [
        "approve-binary",
        "--repo",
        &repo_s,
        "blob.bin",
        "--note",
        "reviewed",
    ];
    assert_eq!(h.run_rust(&bin_args, None, &[]).status.code(), Some(0));

    let fp_args = [
        "approve-finding",
        "--repo",
        &repo_s,
        "--fingerprint",
        &cred_fp,
        "--note",
        "test fixture token",
    ];
    assert_eq!(h.run_rust(&fp_args, None, &[]).status.code(), Some(0));

    let after = h.run_rust(&args, None, &[]);
    assert!(
        !finding_tuples(&after.stdout)
            .iter()
            .any(|(r, _, _, _, _)| r == "binary-review" || r.contains("github")),
        "approved binary and credential must disappear"
    );
}

#[test]
fn history_leaks_and_prepare_public_local_only() {
    let h = Harness::new();
    let repo = h.make_repo("history-corpus", "candidate");

    h.stage(&repo, "README.md", b"# Tool\n\n## Testing\n\nRun it.\n");
    h.stage(&repo, "notes.txt", b"contact owner@northwind.example\n");
    h.commit(&repo, "Initial commit with Northwind in message");

    h.stage(&repo, "notes.txt", b"clean text\n");
    h.commit(&repo, "Clean up notes");

    let repo_s = repo.to_string_lossy().to_string();
    let hist_args = ["check", "--repo", &repo_s, "--mode", "history", "--json"];
    let rust = h.run_rust(&hist_args, None, &[]);
    assert_eq!(rust.status.code(), Some(1));
    let rules: BTreeSet<String> = finding_tuples(&rust.stdout)
        .into_iter()
        .map(|(r, _, _, _, _)| r)
        .collect();
    assert!(
        rules.contains("private-email"),
        "expected private-email; got {rules:?}"
    );
    assert!(
        rules.contains("private-name"),
        "expected private-name; got {rules:?}"
    );

    let prep_args = [
        "prepare-public",
        "--repo",
        &repo_s,
        "--local-only",
        "--target",
        "example-owner/demo",
        "--json",
    ];
    let rust_p = h.run_rust(&prep_args, None, &[]);
    assert_eq!(rust_p.status.code(), Some(1));
    let rust_json: Value = serde_json::from_slice(&rust_p.stdout).unwrap();
    assert!(!rust_json["findings"].as_array().unwrap().is_empty());
    assert!(Path::new(rust_json["report_path"].as_str().unwrap()).is_file());
}

#[test]
fn check_text_file_history_and_readme_preview() {
    let h = Harness::new();

    let sample = b"Northwind product at https://github.com/example-owner/northwind-app\n";
    let ct_blocked = [
        "check-text",
        "--profile",
        "candidate",
        "--target",
        "example-owner/other",
    ];
    assert_eq!(
        h.run_rust(&ct_blocked, Some(sample), &[]).status.code(),
        Some(1)
    );

    let ct_allowed = [
        "check-text",
        "--profile",
        "candidate",
        "--target",
        "example-owner/northwind-app",
    ];
    assert_eq!(
        h.run_rust(&ct_allowed, Some(sample), &[]).status.code(),
        Some(0)
    );

    let repo = h.make_repo("fh-corpus", "candidate");
    h.stage(&repo, "LICENSE", b"MIT\n");
    h.commit(&repo, "Root license");
    h.stage(&repo, "shared.py", b"x = 1\n");
    h.commit(&repo, "Add shared");
    h.git(&repo, &["tag", "upstream"]);
    h.stage(&repo, "fork.py", b"y = 2\n");
    h.commit(&repo, "Add fork");

    let repo_s = repo.to_string_lossy().to_string();
    let fh_args = [
        "file-history",
        "--repo",
        &repo_s,
        "--upstream",
        "upstream",
        "fork.py",
    ];
    let r_fh = h.run_rust(&fh_args, None, &[]);
    assert_eq!(r_fh.status.code(), Some(0));
    let r_val: Value = serde_json::from_slice(&r_fh.stdout).unwrap();
    assert!(r_val.get("commits").is_some() || r_val.is_object());

    h.git(
        &repo,
        &[
            "remote",
            "add",
            "origin",
            "https://github.com/example-owner/demo.git",
        ],
    );
    h.stage(&repo, "docs/hero-light.png", b"PNGDATA-LIGHT");
    h.stage(&repo, "docs/hero-dark.png", b"PNGDATA-DARK");
    h.stage(&repo, "README.md", b"# Demo\n");
    h.commit(&repo, "Add README");

    let fake_gh = h._tmp.path().join("fake-gh");
    fs::write(
        &fake_gh,
        "#!/bin/sh\n\
         cat >/dev/null\n\
         printf '%s' '<picture><source media=\"(prefers-color-scheme: dark)\" srcset=\"docs/hero-dark.png\"><img src=\"docs/hero-light.png\" alt=\"Hero\"></picture><img src=\"docs/missing.png\" alt=\"\">'\n",
    )
    .unwrap();
    fs::set_permissions(&fake_gh, fs::Permissions::from_mode(0o755)).unwrap();
    let fake_gh_s = fake_gh.to_string_lossy().to_string();

    let out_rust = h._tmp.path().join("preview-rust.html");
    let r_prev = h.run_rust(
        &[
            "readme-preview",
            "--repo",
            &repo_s,
            "--output",
            &out_rust.to_string_lossy(),
        ],
        None,
        &[("REPO_GUARD_GH", &fake_gh_s)],
    );
    assert_eq!(r_prev.status.code(), Some(0));
    let r_pv: Value = serde_json::from_slice(&r_prev.stdout).unwrap();
    assert_eq!(r_pv["repos"][0]["missing"].as_array().unwrap().len(), 1);
    assert!(out_rust.is_file());
    let preview_html = fs::read_to_string(&out_rust).unwrap();
    assert!(preview_html.contains("flex-wrap:wrap"));
    assert!(preview_html.contains("justify-content:safe center"));
    assert!(preview_html.contains("max-width:100%"));
}

#[test]
fn pre_push_private_raw_url_uses_remotes_exclusion_without_weakening_new_or_candidate_checks() {
    let h = Harness::new();
    let bare = h._tmp.path().join("origin.git");
    fs::create_dir_all(&bare).unwrap();
    h.git(&bare, &["init", "-q", "--bare", "--initial-branch=main"]);

    let repo = h.make_repo("private-raw-url", "private");
    let bare_s = bare.to_string_lossy().to_string();
    h.git(&repo, &["remote", "add", "origin", &bare_s]);

    // Legacy historical commit already on origin/main containing a >1MB tracked binary blob
    let legacy_blob = vec![0u8; 1_100_000];
    h.stage(&repo, "legacy.bin", &legacy_blob);
    h.commit(&repo, "Legacy import");
    h.git(
        &repo,
        &[
            "-c",
            "core.hooksPath=/dev/null",
            "push",
            "-q",
            "-u",
            "origin",
            "main",
        ],
    );
    let pushed_sha = h.git(&repo, &["rev-parse", "HEAD"]);
    let zero_sha = "0".repeat(40);
    let repo_s = repo.to_string_lossy().to_string();

    // 1. Private repo pushing already-pushed commit to a raw SSH URL (new ref) must pass
    let raw_url = "spark3:spark/git/demo.git";
    let push_stdin = format!("refs/heads/main {pushed_sha} refs/jobs/j1 {zero_sha}\n");
    let res_ok = h.run_rust(
        &["hook", "pre-push", "--repo", &repo_s, raw_url, raw_url],
        Some(push_stdin.as_bytes()),
        &[],
    );
    assert_eq!(
        res_ok.status.code(),
        Some(0),
        "private raw-URL push of already-pushed commit should pass; stderr={}",
        String::from_utf8_lossy(&res_ok.stderr)
    );

    // 2. Private repo pushing a NEW unpushed commit with a secret to the raw URL must STILL FAIL
    let fake_token = format!("ghp_{}", "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2");
    h.stage(
        &repo,
        "new_secret.py",
        format!("TOKEN = \"{fake_token}\"\n").as_bytes(),
    );
    h.commit(&repo, "Unpushed secret");
    let new_sha = h.git(&repo, &["rev-parse", "HEAD"]);
    let new_stdin = format!("refs/heads/main {new_sha} refs/jobs/j2 {zero_sha}\n");
    let res_secret = h.run_rust(
        &["hook", "pre-push", "--repo", &repo_s, raw_url, raw_url],
        Some(new_stdin.as_bytes()),
        &[],
    );
    assert_eq!(
        res_secret.status.code(),
        Some(1),
        "new unpushed secret on private raw-URL push must still be blocked"
    );

    // 3. Candidate (public) repo pushing already-pushed legacy history to a raw URL must STILL FAIL
    h.git(&repo, &["config", "repoGuard.profile", "candidate"]);
    let res_cand = h.run_rust(
        &["hook", "pre-push", "--repo", &repo_s, raw_url, raw_url],
        Some(push_stdin.as_bytes()),
        &[],
    );
    assert_eq!(
        res_cand.status.code(),
        Some(1),
        "candidate profile must still scan full history on raw-URL push"
    );
}

#[test]
fn bin_wrapper_respects_cargo_target_dir_absolute_and_relative() {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let wrapper_src = repo_root.join("bin/repo-guard");
    let compiled_bin = PathBuf::from(env!("CARGO_BIN_EXE_repo-guard"));

    let tmp = TempDir::new().expect("tempdir");

    // Populate a fresh external CARGO_TARGET_DIR with the real compiled binary.
    let ext_target = tmp.path().join("external-target");
    let ext_release = ext_target.join("release");
    fs::create_dir_all(&ext_release).unwrap();
    let ext_bin = ext_release.join("repo-guard");
    fs::copy(&compiled_bin, &ext_bin).unwrap();
    fs::set_permissions(&ext_bin, fs::Permissions::from_mode(0o755)).unwrap();

    // 1. Copy the wrapper into an isolated root with no local target/release/repo-guard so this
    //    test stays red before the fix even when repo_root/target/release/repo-guard exists.
    let isolated_root = tmp.path().join("isolated-repo");
    let isolated_bin_dir = isolated_root.join("bin");
    fs::create_dir_all(&isolated_bin_dir).unwrap();
    let isolated_wrapper = isolated_bin_dir.join("repo-guard");
    fs::copy(&wrapper_src, &isolated_wrapper).unwrap();
    fs::set_permissions(&isolated_wrapper, fs::Permissions::from_mode(0o755)).unwrap();

    // Absolute CARGO_TARGET_DIR
    let out_abs = Command::new(&isolated_wrapper)
        .arg("--version")
        .env("CARGO_TARGET_DIR", &ext_target)
        .output()
        .expect("run wrapper with absolute CARGO_TARGET_DIR");
    assert!(
        out_abs.status.success(),
        "wrapper failed with absolute CARGO_TARGET_DIR: stderr={}",
        String::from_utf8_lossy(&out_abs.stderr)
    );
    let stdout_abs = String::from_utf8_lossy(&out_abs.stdout);
    assert!(
        stdout_abs.contains("repo-guard"),
        "expected version output, got: {stdout_abs}"
    );

    // Relative CARGO_TARGET_DIR (resolved relative to PWD, matching Cargo)
    let rel_name = "relative-target";
    let rel_release = tmp.path().join(rel_name).join("release");
    fs::create_dir_all(&rel_release).unwrap();
    let rel_bin = rel_release.join("repo-guard");
    fs::copy(&compiled_bin, &rel_bin).unwrap();
    fs::set_permissions(&rel_bin, fs::Permissions::from_mode(0o755)).unwrap();

    let out_rel = Command::new(&isolated_wrapper)
        .arg("--version")
        .current_dir(tmp.path())
        .env("CARGO_TARGET_DIR", rel_name)
        .output()
        .expect("run wrapper with relative CARGO_TARGET_DIR");
    assert!(
        out_rel.status.success(),
        "wrapper failed with relative CARGO_TARGET_DIR: stderr={}",
        String::from_utf8_lossy(&out_rel.stderr)
    );
    let stdout_rel = String::from_utf8_lossy(&out_rel.stdout);
    assert!(
        stdout_rel.contains("repo-guard"),
        "expected version output, got: {stdout_rel}"
    );

    // 2. Real bin/repo-guard with external CARGO_TARGET_DIR
    let out_real = Command::new(&wrapper_src)
        .arg("--version")
        .env("CARGO_TARGET_DIR", &ext_target)
        .output()
        .expect("run real bin/repo-guard with CARGO_TARGET_DIR");
    assert!(
        out_real.status.success(),
        "real bin/repo-guard failed with CARGO_TARGET_DIR: stderr={}",
        String::from_utf8_lossy(&out_real.stderr)
    );
    let stdout_real = String::from_utf8_lossy(&out_real.stdout);
    assert!(
        stdout_real.contains("repo-guard"),
        "expected version output, got: {stdout_real}"
    );
}
