//! Real compiled-binary differential parity tests against the `origin/main` Python baseline.
//! Zero mocks: spawns both the compiled Rust binary and the legacy Python baseline on real temp Git repos.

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
    legacy_entry: PathBuf,
    config_dir: PathBuf,
    state_rust: PathBuf,
    state_py: PathBuf,
    rust_bin: PathBuf,
}

impl Harness {
    fn new() -> Self {
        let tmp = TempDir::new().expect("tempdir");
        let legacy_dir = tmp.path().join("legacy");
        fs::create_dir_all(&legacy_dir).unwrap();

        // Extract origin/main Python baseline files dynamically via `git ls-tree` + `git show`.
        let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let tree_out = Command::new("git")
            .current_dir(&repo_root)
            .args(["ls-tree", "--name-only", "origin/main"])
            .output()
            .expect("git ls-tree origin/main");
        assert!(tree_out.status.success(), "git ls-tree origin/main failed");
        let mut legacy_entry = None;
        for name in String::from_utf8_lossy(&tree_out.stdout).lines() {
            if !name.ends_with(".py") || name.starts_with("test_") {
                continue;
            }
            let out = Command::new("git")
                .current_dir(&repo_root)
                .args(["show", &format!("origin/main:{name}")])
                .output()
                .expect("git show origin/main");
            assert!(
                out.status.success(),
                "git show origin/main:{name} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            let dest = legacy_dir.join(name);
            if String::from_utf8_lossy(&out.stdout).contains("def main(") {
                legacy_entry = Some(dest.clone());
            }
            fs::write(&dest, out.stdout).unwrap();
        }
        let legacy_entry = legacy_entry.expect("origin/main Python entrypoint");
        // Copy assets/github-markdown-css for legacy preview
        let assets_src = repo_root.join("assets/github-markdown-css");
        let assets_dst = legacy_dir.join("assets/github-markdown-css");
        fs::create_dir_all(&assets_dst).unwrap();
        for entry in fs::read_dir(&assets_src).unwrap() {
            let e = entry.unwrap();
            if e.path().is_file() {
                fs::copy(e.path(), assets_dst.join(e.file_name())).unwrap();
            }
        }
        // Copy skills/public-repo for policy_hash()
        let skills_dst = legacy_dir.join("skills/public-repo/references");
        fs::create_dir_all(&skills_dst).unwrap();
        fs::write(skills_dst.join("release-review.md"), "# Review\n").unwrap();

        let config_dir = tmp.path().join("config");
        fs::create_dir_all(&config_dir).unwrap();
        fs::write(config_dir.join("policy.toml"), TEST_POLICY).unwrap();
        fs::write(config_dir.join("betterleaks.toml"), TEST_BETTERLEAKS).unwrap();

        let state_rust = tmp.path().join("state-rust");
        let state_py = tmp.path().join("state-py");
        fs::create_dir_all(&state_rust).unwrap();
        fs::create_dir_all(&state_py).unwrap();

        Self {
            _tmp: tmp,
            legacy_entry,
            config_dir,
            state_rust,
            state_py,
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
        self.git(repo, &["-c", "core.hooksPath=/dev/null", "commit", "-qm", msg]);
    }

    fn run_rust(&self, args: &[&str], stdin_data: Option<&[u8]>, extra_env: &[(&str, &str)]) -> Output {
        let mut cmd = Command::new(&self.rust_bin);
        cmd.args(args)
            .env("REPO_GUARD_CONFIG", &self.config_dir)
            .env("REPO_GUARD_STATE", &self.state_rust)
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

    fn run_legacy(&self, args: &[&str], stdin_data: Option<&[u8]>, extra_env: &[(&str, &str)]) -> Output {
        let mut cmd = Command::new("python3");
        cmd.arg(&self.legacy_entry)
            .args(args)
            .env("REPO_GUARD_CONFIG", &self.config_dir)
            .env("REPO_GUARD_STATE", &self.state_py)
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
        let mut child = cmd.spawn().expect("spawn legacy python baseline");
        if let Some(bytes) = stdin_data {
            use std::io::Write;
            child.stdin.take().unwrap().write_all(bytes).unwrap();
        }
        child.wait_with_output().expect("wait legacy")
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
                item.get("fingerprint").and_then(|v| v.as_str()).map(|s| s.to_string()),
            )
        })
        .collect()
}

#[test]
fn parity_staged_credentials_privacy_paths_and_binaries() {
    let h = Harness::new();
    let repo = h.make_repo("staged-corpus", "candidate");

    // 1. Staged credentials + private names + personal paths + worktree + tailscale + .env + binary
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
    let py = h.run_legacy(&args, None, &[]);

    assert_eq!(rust.status.code(), Some(1));
    assert_eq!(py.status.code(), Some(1));
    let rust_set = finding_tuples(&rust.stdout);
    let py_set = finding_tuples(&py.stdout);
    assert_eq!(rust_set, py_set, "staged findings diverged:\nrust={rust_set:#?}\npy={py_set:#?}");

    // 2. Approve binary + approve credential finding in both states -> verify exact parity
    let cred_fp = rust_set
        .iter()
        .find(|(rule, _, _, _, fp)| rule.contains("github") && fp.is_some())
        .and_then(|(_, _, _, _, fp)| fp.clone())
        .expect("github credential finding with fingerprint");

    let bin_args = ["approve-binary", "--repo", &repo_s, "blob.bin", "--note", "reviewed"];
    assert_eq!(h.run_rust(&bin_args, None, &[]).status.code(), Some(0));
    assert_eq!(h.run_legacy(&bin_args, None, &[]).status.code(), Some(0));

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
    assert_eq!(h.run_legacy(&fp_args, None, &[]).status.code(), Some(0));

    let rust_after = h.run_rust(&args, None, &[]);
    let py_after = h.run_legacy(&args, None, &[]);
    assert_eq!(
        finding_tuples(&rust_after.stdout),
        finding_tuples(&py_after.stdout),
        "post-approval findings diverged"
    );
    assert!(
        !finding_tuples(&rust_after.stdout)
            .iter()
            .any(|(r, _, _, _, _)| r == "binary-review" || r.contains("github")),
        "approved binary and credential must disappear"
    );
}

#[test]
fn parity_history_leaks_and_prepare_public_local_only() {
    let h = Harness::new();
    let repo = h.make_repo("history-corpus", "candidate");

    h.stage(&repo, "README.md", b"# Tool\n\n## Testing\n\nRun it.\n");
    h.stage(&repo, "notes.txt", b"contact owner@northwind.example\n");
    h.commit(&repo, "Initial commit with Northwind in message");

    // Remove the leaked line in commit 2 (history scan must still find commit 1, skip removed line)
    h.stage(&repo, "notes.txt", b"clean text\n");
    h.commit(&repo, "Clean up notes");

    let repo_s = repo.to_string_lossy().to_string();
    let hist_args = ["check", "--repo", &repo_s, "--mode", "history", "--json"];
    let rust = h.run_rust(&hist_args, None, &[]);
    let py = h.run_legacy(&hist_args, None, &[]);

    assert_eq!(rust.status.code(), py.status.code());
    assert_eq!(rust.status.code(), Some(1));
    assert_eq!(
        finding_tuples(&rust.stdout),
        finding_tuples(&py.stdout),
        "history findings diverged"
    );

    // prepare-public --local-only --target example-owner/demo --json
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
    let py_p = h.run_legacy(&prep_args, None, &[]);
    assert_eq!(rust_p.status.code(), py_p.status.code());
    let rust_json: Value = serde_json::from_slice(&rust_p.stdout).unwrap();
    let py_json: Value = serde_json::from_slice(&py_p.stdout).unwrap();
    let rust_rules: BTreeSet<String> = rust_json["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| format!("{}:{}:{}", f["rule"], f["path"], f["line"]))
        .collect();
    let py_rules: BTreeSet<String> = py_json["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| format!("{}:{}:{}", f["rule"], f["path"], f["line"]))
        .collect();
    assert_eq!(rust_rules, py_rules, "prepare-public findings diverged");
    assert!(Path::new(rust_json["report_path"].as_str().unwrap()).is_file());
}

#[test]
fn parity_check_text_and_file_history_and_readme_preview() {
    let h = Harness::new();

    // 1. check-text parity
    let sample = b"Northwind product at https://github.com/example-owner/northwind-app\n";
    let ct_blocked = ["check-text", "--profile", "candidate", "--target", "example-owner/other"];
    let r1 = h.run_rust(&ct_blocked, Some(sample), &[]);
    let p1 = h.run_legacy(&ct_blocked, Some(sample), &[]);
    assert_eq!(r1.status.code(), Some(1));
    assert_eq!(r1.status.code(), p1.status.code());

    let ct_allowed = ["check-text", "--profile", "candidate", "--target", "example-owner/northwind-app"];
    let r2 = h.run_rust(&ct_allowed, Some(sample), &[]);
    let p2 = h.run_legacy(&ct_allowed, Some(sample), &[]);
    assert_eq!(r2.status.code(), Some(0));
    assert_eq!(r2.status.code(), p2.status.code());

    // 2. file-history parity
    let repo = h.make_repo("fh-corpus", "candidate");
    h.stage(&repo, "LICENSE", b"MIT\n");
    h.commit(&repo, "Root license");
    h.stage(&repo, "shared.py", b"x = 1\n");
    h.commit(&repo, "Add shared");
    h.git(&repo, &["tag", "upstream"]);
    h.stage(&repo, "fork.py", b"y = 2\n");
    h.commit(&repo, "Add fork");

    let repo_s = repo.to_string_lossy().to_string();
    let fh_args = ["file-history", "--repo", &repo_s, "--upstream", "upstream", "fork.py"];
    let r_fh = h.run_rust(&fh_args, None, &[]);
    let p_fh = h.run_legacy(&fh_args, None, &[]);
    assert_eq!(r_fh.status.code(), Some(0));
    assert_eq!(r_fh.status.code(), p_fh.status.code());
    let r_val: Value = serde_json::from_slice(&r_fh.stdout).unwrap();
    let p_val: Value = serde_json::from_slice(&p_fh.stdout).unwrap();
    assert_eq!(r_val, p_val, "file-history JSON diverged");

    // 3. readme-preview parity (real temp repo + real executable fake gh script)
    h.git(&repo, &["remote", "add", "origin", "https://github.com/example-owner/demo.git"]);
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
    let out_py = h._tmp.path().join("preview-py.html");
    let r_prev = h.run_rust(
        &["readme-preview", "--repo", &repo_s, "--output", &out_rust.to_string_lossy()],
        None,
        &[("REPO_GUARD_GH", &fake_gh_s)],
    );
    let p_prev = h.run_legacy(
        &["readme-preview", "--repo", &repo_s, "--output", &out_py.to_string_lossy()],
        None,
        &[("REPO_GUARD_GH", &fake_gh_s)],
    );
    assert_eq!(r_prev.status.code(), Some(0));
    assert_eq!(p_prev.status.code(), Some(0));
    let r_pv: Value = serde_json::from_slice(&r_prev.stdout).unwrap();
    let p_pv: Value = serde_json::from_slice(&p_prev.stdout).unwrap();
    assert_eq!(r_pv["repos"][0]["missing"], p_pv["repos"][0]["missing"]);
    assert_eq!(r_pv["repos"][0]["warnings"], p_pv["repos"][0]["warnings"]);
    assert!(out_rust.is_file());
}
