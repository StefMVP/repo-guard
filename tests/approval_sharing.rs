//! Real-binary proof that approvals follow the repository, not the clone:
//! an approval made in a checkout or worktree holds in a bare mirror clone
//! scanned the way land scans it (a `--no-checkout` worktree of the mirror),
//! and approvals stored under the old per-clone key are still read.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use serde_json::Value;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use tempfile::TempDir;

const POLICY: &str = "version = 1\nprivate_repo_owner = \"example-owner\"\n";
const BETTERLEAKS: &str = "[extend]\nuseDefault = true\n";

struct Env {
    tmp: TempDir,
    config: PathBuf,
    state: PathBuf,
}

impl Env {
    fn new() -> Self {
        let tmp = TempDir::new().unwrap();
        let config = tmp.path().join("config");
        let state = tmp.path().join("state");
        fs::create_dir_all(&config).unwrap();
        fs::create_dir_all(&state).unwrap();
        fs::write(config.join("policy.toml"), POLICY).unwrap();
        fs::write(config.join("betterleaks.toml"), BETTERLEAKS).unwrap();
        Self { tmp, config, state }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.tmp.path().join(name)
    }

    fn git(&self, dir: &Path, args: &[&str]) -> String {
        let out = Command::new("git")
            .current_dir(dir)
            .args(args)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    fn guard(&self, args: &[&str], stdin: Option<&str>) -> Output {
        let mut child = Command::new(env!("CARGO_BIN_EXE_repo-guard"))
            .args(args)
            .env("REPO_GUARD_CONFIG", &self.config)
            .env("REPO_GUARD_STATE", &self.state)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut input = child.stdin.take().unwrap();
        input
            .write_all(stdin.unwrap_or_default().as_bytes())
            .unwrap();
        drop(input);
        child.wait_with_output().unwrap()
    }

    /// Clone `origin` as a working checkout with a test identity.
    fn checkout(&self, origin: &Path, name: &str) -> PathBuf {
        let dir = self.path(name);
        self.git(
            self.tmp.path(),
            &[
                "clone",
                "-q",
                &origin.to_string_lossy(),
                &dir.to_string_lossy(),
            ],
        );
        for (key, value) in [
            ("user.name", "Example"),
            ("user.email", "example@example.invalid"),
            ("commit.gpgsign", "false"),
            ("repoGuard.profile", "private"),
        ] {
            self.git(&dir, &["config", key, value]);
        }
        dir
    }

    fn commit(&self, repo: &Path, files: &[(&str, &[u8])], message: &str) -> String {
        for (rel, body) in files {
            fs::write(repo.join(rel), body).unwrap();
            self.git(repo, &["add", "--", rel]);
        }
        self.git(
            repo,
            &["-c", "core.hooksPath=/dev/null", "commit", "-qm", message],
        );
        self.git(repo, &["rev-parse", "HEAD"])
    }

    /// Staged findings as (rule, fingerprint) pairs.
    fn staged_findings(&self, repo: &Path) -> Vec<(String, Option<String>)> {
        let out = self.guard(
            &[
                "check",
                "--repo",
                &repo.to_string_lossy(),
                "--mode",
                "staged",
                "--json",
            ],
            None,
        );
        let value: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|err| {
            panic!(
                "check json: {err}\n{}",
                String::from_utf8_lossy(&out.stderr)
            )
        });
        value
            .as_array()
            .unwrap()
            .iter()
            .map(|f| {
                (
                    f["rule"].as_str().unwrap_or_default().to_string(),
                    f["fingerprint"].as_str().map(str::to_string),
                )
            })
            .collect()
    }

    /// Run the pre-push hook the way land does: in a `--no-checkout`
    /// detached worktree of the bare mirror.
    fn mirror_pre_push(&self, mirror: &Path, tip: &str, base: &str, name: &str) -> Output {
        let wt = self.path(name);
        self.git(
            mirror,
            &[
                "worktree",
                "add",
                "--no-checkout",
                "--detach",
                &wt.to_string_lossy(),
                tip,
            ],
        );
        self.guard(
            &[
                "hook",
                "--repo",
                &wt.to_string_lossy(),
                "pre-push",
                "origin",
                "https://github.com/example-owner/demo.git",
            ],
            Some(&format!("HEAD {tip} refs/heads/main {base}\n")),
        )
    }
}

fn fake_token() -> String {
    format!("ghp_{}", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8")
}

fn credential_fingerprint(findings: &[(String, Option<String>)]) -> String {
    findings
        .iter()
        .find(|(rule, fp)| rule.contains("github") && fp.is_some())
        .and_then(|(_, fp)| fp.clone())
        .unwrap_or_else(|| panic!("no github credential finding: {findings:?}"))
}

#[test]
fn approvals_in_checkout_and_worktree_hold_in_land_mirror() {
    let env = Env::new();
    let origin = env.path("origin.git");
    fs::create_dir_all(&origin).unwrap();
    env.git(&origin, &["init", "-q", "--bare", "--initial-branch=main"]);

    let checkout = env.checkout(&origin, "checkout");
    let base = env.commit(&checkout, &[("README.md", b"# demo\n")], "init");
    env.git(&checkout, &["push", "-q", "origin", "main"]);
    let worktree = env.path("checkout-wt");
    env.git(
        &checkout,
        &["worktree", "add", "-q", &worktree.to_string_lossy(), "HEAD"],
    );
    // The checkout and the mirror name one GitHub repository in two forms.
    env.git(
        &checkout,
        &[
            "remote",
            "set-url",
            "origin",
            "git@github.com:Example-Owner/demo.git",
        ],
    );

    // Approve a credential fixture in the checkout.
    let token = format!("TOKEN = \"{}\"\n", fake_token());
    fs::write(checkout.join("fixture.py"), &token).unwrap();
    env.git(&checkout, &["add", "fixture.py"]);
    let fp = credential_fingerprint(&env.staged_findings(&checkout));
    let approve = env.guard(
        &[
            "approve-finding",
            "--repo",
            &checkout.to_string_lossy(),
            "--fingerprint",
            &fp,
            "--note",
            "fake test login",
        ],
        None,
    );
    assert!(approve.status.success(), "{approve:?}");

    // Approve a binary in the worktree of the checkout.
    fs::write(worktree.join("blob.bin"), b"\x00\x01\x02binary").unwrap();
    env.git(&worktree, &["add", "blob.bin"]);
    let approve_bin = env.guard(
        &[
            "approve-binary",
            "--repo",
            &worktree.to_string_lossy(),
            "blob.bin",
            "--note",
            "reviewed",
        ],
        None,
    );
    assert!(approve_bin.status.success(), "{approve_bin:?}");
    env.git(
        &worktree,
        &["-c", "core.hooksPath=/dev/null", "commit", "-qm", "bin"],
    );
    assert!(
        env.staged_findings(&checkout).is_empty(),
        "approvals must hold in the checkout itself"
    );
    env.commit(&checkout, &[], "fixture");
    let wt_head = env.git(&worktree, &["rev-parse", "HEAD"]);
    env.git(
        &checkout,
        &[
            "-c",
            "core.hooksPath=/dev/null",
            "merge",
            "-q",
            "--no-edit",
            &wt_head,
        ],
    );
    let tip = env.git(&checkout, &["rev-parse", "HEAD"]);
    env.git(
        &checkout,
        &["push", "-q", &origin.to_string_lossy(), "HEAD:main"],
    );

    // A bare mirror clone, as land makes it, with another common dir.
    let mirror = env.path("mirror.git");
    env.git(
        env.tmp.path(),
        &[
            "clone",
            "-q",
            "--bare",
            &origin.to_string_lossy(),
            &mirror.to_string_lossy(),
        ],
    );
    env.git(
        &mirror,
        &[
            "remote",
            "set-url",
            "origin",
            "https://github.com/example-owner/demo.git",
        ],
    );
    let out = env.mirror_pre_push(&mirror, &tip, &base, "mirror-wt");
    assert_eq!(
        out.status.code(),
        Some(0),
        "approved content must pass in the mirror:\n{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    // An unapproved credential still fails in the mirror.
    let other = format!("KEY = \"ghp_{}\"\n", "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2");
    let bad_tip = env.commit(&checkout, &[("other.py", other.as_bytes())], "other");
    env.git(
        &checkout,
        &["push", "-q", &origin.to_string_lossy(), "HEAD:main"],
    );
    env.git(
        &mirror,
        &["fetch", "-q", &origin.to_string_lossy(), "main:main"],
    );
    let bad = env.mirror_pre_push(&mirror, &bad_tip, &tip, "mirror-wt-bad");
    assert_eq!(
        bad.status.code(),
        Some(1),
        "unapproved credential must fail"
    );
}

#[test]
fn approvals_under_the_old_per_clone_key_are_still_read() {
    let env = Env::new();
    let origin = env.path("origin.git");
    fs::create_dir_all(&origin).unwrap();
    env.git(&origin, &["init", "-q", "--bare", "--initial-branch=main"]);
    let checkout = env.checkout(&origin, "checkout");
    let base = env.commit(&checkout, &[("README.md", b"# demo\n")], "init");
    env.git(&checkout, &["push", "-q", "origin", "main"]);

    // With no remote, approvals use the per-clone (common-dir) key, which is
    // the key every approval made before this change has.
    env.git(&checkout, &["remote", "remove", "origin"]);
    let token = format!("TOKEN = \"{}\"\n", fake_token());
    fs::write(checkout.join("fixture.py"), &token).unwrap();
    env.git(&checkout, &["add", "fixture.py"]);
    let fp = credential_fingerprint(&env.staged_findings(&checkout));
    let approve = env.guard(
        &[
            "approve-finding",
            "--repo",
            &checkout.to_string_lossy(),
            "--fingerprint",
            &fp,
            "--note",
            "fake test login",
        ],
        None,
    );
    assert!(approve.status.success(), "{approve:?}");
    assert!(
        env.staged_findings(&checkout).is_empty(),
        "no-remote fallback key must work"
    );
    let legacy: Vec<PathBuf> = fs::read_dir(&env.state)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(legacy.len(), 1, "one per-clone state dir: {legacy:?}");
    let legacy = legacy[0].clone();

    // Adding the remote moves the old approval to the shared key.
    env.git(
        &checkout,
        &[
            "remote",
            "add",
            "origin",
            "https://github.com/example-owner/demo.git",
        ],
    );
    assert!(
        env.staged_findings(&checkout).is_empty(),
        "old per-clone approval must still be read"
    );
    assert!(!legacy.join("scanner-exceptions.json").exists());
    assert!(legacy.join("scanner-exceptions.json.migrated").is_file());

    // And it holds in a land mirror of the same repository.
    let tip = env.commit(&checkout, &[], "fixture");
    env.git(
        &checkout,
        &["push", "-q", &origin.to_string_lossy(), "HEAD:main"],
    );
    let mirror = env.path("mirror.git");
    env.git(
        env.tmp.path(),
        &[
            "clone",
            "-q",
            "--bare",
            &origin.to_string_lossy(),
            &mirror.to_string_lossy(),
        ],
    );
    env.git(
        &mirror,
        &[
            "remote",
            "set-url",
            "origin",
            "https://github.com/example-owner/demo.git",
        ],
    );
    let out = env.mirror_pre_push(&mirror, &tip, &base, "mirror-wt");
    assert_eq!(
        out.status.code(),
        Some(0),
        "migrated approval must hold in the mirror:\n{}",
        String::from_utf8_lossy(&out.stdout)
    );
}
