//! Prove-failure-first real-binary integration tests for Wave 1 capabilities:
//! 1. `check --mode tracked`
//! 2. Security/privacy/integrity `readme-check` + optional `design lint readme` delegation
//! 3. Typed Plugin API v1 runner (`[plugins]` + `~/.config/repo-guard/plugins/` + `--strict-public`)
//! 4. `gh-wrapper` enforcement
//! 5. Read-only commands never leak empty state directories
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use serde_json::Value;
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
]
"#;

const TEST_BETTERLEAKS: &str = "[extend]\nuseDefault = true\n";

struct Env {
    _tmp: TempDir,
    config_dir: PathBuf,
    state_dir: PathBuf,
    bin: PathBuf,
}

impl Env {
    fn new() -> Self {
        let tmp = TempDir::new().unwrap();
        let config_dir = tmp.path().join("config");
        let state_dir = tmp.path().join("state");
        fs::create_dir_all(&config_dir).unwrap();
        fs::create_dir_all(&state_dir).unwrap();
        fs::write(config_dir.join("policy.toml"), TEST_POLICY).unwrap();
        fs::write(config_dir.join("betterleaks.toml"), TEST_BETTERLEAKS).unwrap();
        Self {
            _tmp: tmp,
            config_dir,
            state_dir,
            bin: PathBuf::from(env!("CARGO_BIN_EXE_repo-guard")),
        }
    }

    fn make_repo(&self, name: &str) -> PathBuf {
        let dir = self._tmp.path().join(name);
        fs::create_dir_all(&dir).unwrap();
        self.git(&dir, &["init", "-q", "--initial-branch=main"]);
        self.git(&dir, &["config", "user.name", "Example"]);
        self.git(&dir, &["config", "user.email", "example@example.invalid"]);
        self.git(&dir, &["config", "commit.gpgsign", "false"]);
        self.git(&dir, &["config", "repoGuard.profile", "candidate"]);
        dir
    }

    fn git(&self, repo: &Path, args: &[&str]) {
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
    }

    fn commit_file(&self, repo: &Path, rel: &str, content: &[u8]) {
        let path = repo.join(rel);
        if let Some(p) = path.parent() {
            fs::create_dir_all(p).unwrap();
        }
        fs::write(&path, content).unwrap();
        self.git(repo, &["add", "--", rel]);
        self.git(
            repo,
            &[
                "-c",
                "core.hooksPath=/dev/null",
                "commit",
                "-qm",
                &format!("add {rel}"),
            ],
        );
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(&self.bin)
            .args(args)
            .env("REPO_GUARD_CONFIG", &self.config_dir)
            .env("REPO_GUARD_STATE", &self.state_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .expect("run repo-guard")
    }
}

#[test]
fn tracked_mode_proves_failure_then_passes_clean() {
    let env = Env::new();
    let repo = env.make_repo("tracked-repo");
    let fake_token = format!("ghp_{}", "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2");

    // Prove failure on tracked secret, personal path, and private name
    let bob_path = format!("{}/bob/data", "/home");
    env.commit_file(
        &repo,
        "src/config.txt",
        format!("TOKEN={fake_token}\nPATH={bob_path}\nORG=Northwind\n").as_bytes(),
    );
    let repo_s = repo.to_string_lossy().to_string();
    let bad = env.run(&["check", "--repo", &repo_s, "--mode", "tracked", "--json"]);
    assert_eq!(bad.status.code(), Some(1), "expected tracked scan failure");
    let findings: Value = serde_json::from_slice(&bad.stdout).unwrap();
    let rules: Vec<&str> = findings
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["rule"].as_str().unwrap())
        .collect();
    assert!(
        rules.contains(&"personal-path"),
        "missing personal-path: {rules:?}"
    );
    assert!(
        rules.contains(&"private-name"),
        "missing private-name: {rules:?}"
    );
    assert!(
        rules.iter().any(|r| r.contains("github")),
        "missing credential: {rules:?}"
    );

    // Fix tracked file -> prove clean pass
    env.commit_file(
        &repo,
        "src/config.txt",
        b"PATH=/home/example/data\nORG=Acme\n",
    );
    let clean = env.run(&["check", "--repo", &repo_s, "--mode", "tracked", "--json"]);
    assert_eq!(
        clean.status.code(),
        Some(0),
        "expected clean tracked scan, got: {}",
        String::from_utf8_lossy(&clean.stdout)
    );
}

#[test]
fn readme_check_security_integrity_and_optional_design_delegation() {
    let env = Env::new();
    let repo = env.make_repo("readme-repo");

    // Create oversized unapproved asset (> 3 MB) and valid small assets
    let big_bytes = vec![b'X'; 3_200_000];
    env.commit_file(&repo, "docs/huge.png", &big_bytes);
    env.commit_file(&repo, "docs/light.png", b"small-light");
    env.commit_file(&repo, "docs/dark.png", b"small-dark");
    env.commit_file(&repo, "LICENSE", b"MIT\n");

    let fake_token = format!("ghp_{}", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8");
    // Contains broken local link, oversized unapproved asset, private term, credential,
    // plus design-only issues (missing alt, unthemed picture, checklist heading).
    let bad_readme = format!(
        "\
# Project

![](docs/light.png)
[broken](docs/does-not-exist.md)
![huge](docs/huge.png)
<picture><img src=\"docs/light.png\" alt=\"Light\"></picture>
Internal Northwind doc with {fake_token}.

## Testing

All tests pass.
"
    );
    env.commit_file(&repo, "README.md", bad_readme.as_bytes());
    let repo_s = repo.to_string_lossy().to_string();

    // 1. Without `design` on PATH: security/privacy/integrity checks fire; design rules skip cleanly.
    let bad_no_design = Command::new(&env.bin)
        .args(["readme-check", "--repo", &repo_s, "--json"])
        .env("REPO_GUARD_CONFIG", &env.config_dir)
        .env("REPO_GUARD_STATE", &env.state_dir)
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("run readme-check without design");
    assert_eq!(
        bad_no_design.status.code(),
        Some(1),
        "expected readme-check failure; stderr={}",
        String::from_utf8_lossy(&bad_no_design.stderr)
    );
    let findings_no_design: Value = serde_json::from_slice(&bad_no_design.stdout).unwrap();
    let rules_no_design: Vec<&str> = findings_no_design
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["rule"].as_str().unwrap())
        .collect();
    assert!(
        rules_no_design.contains(&"readme-broken-link"),
        "missing readme-broken-link: {rules_no_design:?}"
    );
    assert!(
        rules_no_design.contains(&"readme-oversized-asset"),
        "missing readme-oversized-asset: {rules_no_design:?}"
    );
    assert!(
        rules_no_design.contains(&"private-name"),
        "missing private-name: {rules_no_design:?}"
    );
    assert!(
        rules_no_design.iter().any(|r| r.contains("github")),
        "missing credential finding: {rules_no_design:?}"
    );
    for removed in [
        "readme-missing-alt",
        "readme-missing-dark-source",
        "readme-checklist",
    ] {
        assert!(
            !rules_no_design.contains(&removed),
            "duplicate design rule {removed} must be deleted: {rules_no_design:?}"
        );
    }

    // 2. With `design` on PATH: design rules are delegated via `design lint readme --json`
    // and duplicate `readme/broken-link` is suppressed.
    let fake_bin = env._tmp.path().join("fake-design-bin");
    fs::create_dir_all(&fake_bin).unwrap();
    let design_args_log = env._tmp.path().join("design-args.txt");
    let fake_design = fake_bin.join("design");
    fs::write(
        &fake_design,
        format!(
            r#"#!/bin/sh
printf '%s\n' "$*" > {log:?}
if grep -q '!\[\]' "$3"; then
  printf '%s\n' '{{"file":"'"$3"'","findings":[{{"severity":"error","rule":"readme/missing-alt","file":"'"$3"'","line":3,"message":"missing alt text","fix_hint":"Add alt text"}},{{"severity":"warning","rule":"readme/theme-picture-pairing","file":"'"$3"'","line":6,"message":"missing dark source","fix_hint":"Add dark source"}},{{"severity":"error","rule":"readme/broken-link","file":"'"$3"'","line":4,"message":"duplicate broken link"}}]}}'
  exit 1
fi
printf '%s\n' '{{"file":"'"$3"'","findings":[]}}'
exit 0
"#,
            log = design_args_log.to_string_lossy()
        ),
    )
    .unwrap();
    fs::set_permissions(&fake_design, fs::Permissions::from_mode(0o755)).unwrap();
    let path_with_design = format!("{}:/usr/bin:/bin", fake_bin.display());

    let bad_with_design = Command::new(&env.bin)
        .args([
            "readme-check",
            "--repo",
            &repo_s,
            "--json",
            "--strict-public",
        ])
        .env("REPO_GUARD_CONFIG", &env.config_dir)
        .env("REPO_GUARD_STATE", &env.state_dir)
        .env("PATH", &path_with_design)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("run readme-check with design");
    assert_eq!(bad_with_design.status.code(), Some(1));
    let findings_with_design: Value = serde_json::from_slice(&bad_with_design.stdout).unwrap();
    let items = findings_with_design.as_array().unwrap();
    let rules_with_design: Vec<&str> = items.iter().map(|f| f["rule"].as_str().unwrap()).collect();
    assert!(
        rules_with_design.contains(&"readme/missing-alt"),
        "expected delegated readme/missing-alt: {rules_with_design:?}"
    );
    assert!(
        rules_with_design.contains(&"readme/theme-picture-pairing"),
        "expected delegated readme/theme-picture-pairing: {rules_with_design:?}"
    );
    assert!(
        !rules_with_design.contains(&"readme/broken-link"),
        "duplicate readme/broken-link should be suppressed: {rules_with_design:?}"
    );
    let delegated = items
        .iter()
        .find(|f| f["rule"].as_str() == Some("readme/missing-alt"))
        .unwrap();
    assert_eq!(
        delegated["path"].as_str(),
        Some("README.md"),
        "delegated finding paths must be repo-relative"
    );
    let recorded_args = fs::read_to_string(&design_args_log).unwrap();
    assert!(
        recorded_args.contains("lint readme")
            && recorded_args.contains("--json")
            && recorded_args.contains("--strict-public"),
        "expected --strict-public forwarded to design CLI: {recorded_args}"
    );

    // 3. Clean README -> passes with exit 0 both with and without design
    let good_readme = "\
# Project

<picture>
  <source media=\"(prefers-color-scheme: dark)\" srcset=\"docs/dark.png\">
  <img src=\"docs/light.png\" alt=\"Project screenshot\">
</picture>

See [LICENSE](LICENSE).
";
    env.commit_file(&repo, "README.md", good_readme.as_bytes());
    for path_val in ["/usr/bin:/bin", path_with_design.as_str()] {
        let good = Command::new(&env.bin)
            .args(["readme-check", "--repo", &repo_s, "--json"])
            .env("REPO_GUARD_CONFIG", &env.config_dir)
            .env("REPO_GUARD_STATE", &env.state_dir)
            .env("PATH", path_val)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .expect("run clean readme-check");
        assert_eq!(
            good.status.code(),
            Some(0),
            "expected clean readme-check (PATH={path_val}), got stdout={} stderr={}",
            String::from_utf8_lossy(&good.stdout),
            String::from_utf8_lossy(&good.stderr)
        );
    }
}

#[test]
fn read_only_commands_create_zero_state_directories() {
    let env = Env::new();
    let repo = env.make_repo("no-leak-repo");
    env.commit_file(&repo, "README.md", b"# Clean Repo\n\nSimple tool.\n");
    env.commit_file(&repo, "LICENSE", b"MIT\n");
    fs::write(repo.join("staged.txt"), b"clean staged line\n").unwrap();
    env.git(&repo, &["add", "staged.txt"]);

    let repo_s = repo.to_string_lossy().to_string();
    let fresh_state = env._tmp.path().join("fresh-state-no-leak");
    fs::create_dir_all(&fresh_state).unwrap();

    for args in [
        vec!["check", "--repo", &repo_s, "--mode", "staged"],
        vec!["check", "--repo", &repo_s, "--mode", "tracked"],
        vec!["check", "--repo", &repo_s, "--mode", "history"],
        vec!["hook", "--repo", &repo_s, "pre-commit"],
        vec!["status", "--repo", &repo_s],
        vec!["readme-check", "--repo", &repo_s],
    ] {
        let out = Command::new(&env.bin)
            .args(&args)
            .env("REPO_GUARD_CONFIG", &env.config_dir)
            .env("REPO_GUARD_STATE", &fresh_state)
            .env("PATH", "/usr/bin:/bin")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .expect("run read-only command");
        assert_eq!(
            out.status.code(),
            Some(0),
            "command {args:?} failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let entries: Vec<_> = fs::read_dir(&fresh_state)
            .unwrap()
            .filter_map(|e| e.ok())
            .collect();
        assert!(
            entries.is_empty(),
            "read-only command {args:?} leaked state entries: {entries:?}"
        );
    }

    // Write commands (e.g. approve-binary) DO create the repo state directory on demand.
    fs::write(repo.join("asset.bin"), b"\x00\x01\x02bin").unwrap();
    env.git(&repo, &["add", "asset.bin"]);
    let approve = Command::new(&env.bin)
        .args([
            "approve-binary",
            "--repo",
            &repo_s,
            "asset.bin",
            "--note",
            "Reviewed sample binary",
        ])
        .env("REPO_GUARD_CONFIG", &env.config_dir)
        .env("REPO_GUARD_STATE", &fresh_state)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("run approve-binary");
    assert_eq!(
        approve.status.code(),
        Some(0),
        "approve-binary failed: {}",
        String::from_utf8_lossy(&approve.stderr)
    );
    let entries: Vec<_> = fs::read_dir(&fresh_state)
        .unwrap()
        .filter_map(|e| e.ok())
        .collect();
    assert_eq!(
        entries.len(),
        1,
        "approve-binary should create exactly one state dir"
    );
    assert!(
        entries[0].path().join("binary-reviews.json").is_file(),
        "binary-reviews.json missing inside state dir"
    );
}

#[test]
fn plugin_api_v1_runner_and_strict_public_isolation() {
    let env = Env::new();
    let repo = env.make_repo("plugin-repo");
    env.commit_file(&repo, "README.md", b"# Clean Repo\n");

    // 1. Install a real executable USER-GLOBAL plugin in $REPO_GUARD_CONFIG/plugins/global-taste/
    let global_dir = env.config_dir.join("plugins/global-taste");
    fs::create_dir_all(&global_dir).unwrap();
    fs::write(
        global_dir.join("plugin.toml"),
        r#"id = "global-taste"
version = "0.1.0"
api_version = 1
scope = "global"
hosts = ["repo-guard"]
capabilities = ["lint"]

[lint]
cmd = ["./check"]
hooks = ["readme", "tracked"]
"#,
    )
    .unwrap();
    let global_check = global_dir.join("check");
    fs::write(
        &global_check,
        r#"#!/bin/sh
read -r payload
case "$payload" in
  *'"api_version":1'*) ;;
  *) echo "bad request" >&2; exit 2 ;;
esac
printf '%s\n' '{"plugin_id":"global-taste","findings":[{"severity":"error","rule":"global/private-rule","file":"README.md","line":1,"message":"Global personal rule triggered.","fix_hint":"Only active locally."}]}'
exit 1
"#,
    )
    .unwrap();
    fs::set_permissions(&global_check, fs::Permissions::from_mode(0o755)).unwrap();

    // 2. Install a real executable PROJECT-LOCAL plugin via .repo-guard.toml [plugins]
    let proj_plugin_dir = repo.join("plugins/project-lint");
    fs::create_dir_all(&proj_plugin_dir).unwrap();
    fs::write(
        proj_plugin_dir.join("plugin.toml"),
        r#"id = "project-lint"
version = "0.1.0"
api_version = 1
scope = "project"
hosts = ["repo-guard"]
capabilities = ["lint"]

[lint]
cmd = ["./check"]
hooks = ["readme"]
"#,
    )
    .unwrap();
    let proj_check = proj_plugin_dir.join("check");
    fs::write(
        &proj_check,
        r#"#!/bin/sh
cat >/dev/null
printf '%s\n' '{"plugin_id":"project-lint","findings":[{"severity":"warning","rule":"project/readme-rule","file":"README.md","line":1,"message":"Project rule fired.","fix_hint":"Fix project rule."}]}'
exit 1
"#,
    )
    .unwrap();
    fs::set_permissions(&proj_check, fs::Permissions::from_mode(0o755)).unwrap();
    env.commit_file(
        &repo,
        ".repo-guard.toml",
        b"[plugins]\npaths = [\"plugins/project-lint\"]\n",
    );

    let repo_s = repo.to_string_lossy().to_string();

    // Default run: BOTH global-taste and project-lint fire
    let both = env.run(&["readme-check", "--repo", &repo_s, "--json"]);
    assert_eq!(both.status.code(), Some(1));
    let both_findings: Value = serde_json::from_slice(&both.stdout).unwrap();
    let both_rules: Vec<&str> = both_findings
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["rule"].as_str().unwrap())
        .collect();
    assert!(
        both_rules.contains(&"global/private-rule"),
        "expected global plugin: {both_rules:?}"
    );
    assert!(
        both_rules.contains(&"project/readme-rule"),
        "expected project plugin: {both_rules:?}"
    );

    // --strict-public: user-global plugin MUST be disabled; project plugin stays active
    let strict = env.run(&[
        "readme-check",
        "--repo",
        &repo_s,
        "--json",
        "--strict-public",
    ]);
    assert_eq!(strict.status.code(), Some(1));
    let strict_findings: Value = serde_json::from_slice(&strict.stdout).unwrap();
    let strict_rules: Vec<&str> = strict_findings
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["rule"].as_str().unwrap())
        .collect();
    assert!(
        !strict_rules.contains(&"global/private-rule"),
        "--strict-public must disable global plugin: {strict_rules:?}"
    );
    assert!(
        strict_rules.contains(&"project/readme-rule"),
        "--strict-public must keep project plugin: {strict_rules:?}"
    );

    // Fail-closed: broken plugin JSON causes exit 2
    fs::write(&proj_check, "#!/bin/sh\necho 'not-json'\nexit 0\n").unwrap();
    let broken = env.run(&[
        "readme-check",
        "--repo",
        &repo_s,
        "--json",
        "--strict-public",
    ]);
    assert_eq!(
        broken.status.code(),
        Some(2),
        "malformed plugin output must fail closed with exit 2"
    );
}

#[test]
fn gh_wrapper_blocks_public_creation_and_private_leaks() {
    let env = Env::new();
    let fake_gh = env._tmp.path().join("fake-gh");
    fs::write(&fake_gh, "#!/bin/sh\necho \"GH_OK:$*\"\n").unwrap();
    fs::set_permissions(&fake_gh, fs::Permissions::from_mode(0o755)).unwrap();

    // 1. Public repo creation blocked
    let blocked_pub = Command::new(&env.bin)
        .args([
            "gh-wrapper",
            "--",
            "repo",
            "create",
            "example-owner/new-repo",
        ])
        .env("REPO_GUARD_CONFIG", &env.config_dir)
        .env("REPO_GUARD_STATE", &env.state_dir)
        .env("REPO_GUARD_GH", &fake_gh)
        .output()
        .unwrap();
    assert_eq!(blocked_pub.status.code(), Some(1));

    // 2. Private name in PR body blocked
    let blocked_pr = Command::new(&env.bin)
        .args([
            "gh-wrapper",
            "--",
            "pr",
            "create",
            "-t",
            "Update",
            "-b",
            "Northwind internal",
        ])
        .env("REPO_GUARD_CONFIG", &env.config_dir)
        .env("REPO_GUARD_STATE", &env.state_dir)
        .env("REPO_GUARD_GH", &fake_gh)
        .output()
        .unwrap();
    assert_eq!(blocked_pr.status.code(), Some(1));

    // 3. Clean PR body forwarded to real gh
    let ok_pr = Command::new(&env.bin)
        .args([
            "gh-wrapper",
            "--",
            "pr",
            "create",
            "-t",
            "Update",
            "-b",
            "Clean release notes",
        ])
        .env("REPO_GUARD_CONFIG", &env.config_dir)
        .env("REPO_GUARD_STATE", &env.state_dir)
        .env("REPO_GUARD_GH", &fake_gh)
        .output()
        .unwrap();
    assert_eq!(ok_pr.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&ok_pr.stdout).contains("GH_OK:pr create"));
}

#[test]
fn clean_history_works_without_origin_remote() {
    let env = Env::new();
    let repo = env.make_repo("local-only-app");
    env.commit_file(&repo, ".gitignore", b".worktrees/\n");
    env.commit_file(&repo, "README.md", b"# Fresh App\n");
    env.commit_file(&repo, "LICENSE", b"MIT\n");

    let fake_bin = env._tmp.path().join("fake-bin-clean");
    fs::create_dir_all(&fake_bin).unwrap();
    let fake_gh = fake_bin.join("gh");
    fs::write(
        &fake_gh,
        "#!/bin/sh\nif [ \"$1\" = \"api\" ] && [ \"$2\" = \"user\" ]; then\n  printf '{\"login\":\"example-owner\",\"id\":42}\\n'\n  exit 0\nfi\nexit 1\n",
    )
    .unwrap();
    fs::set_permissions(&fake_gh, fs::Permissions::from_mode(0o755)).unwrap();

    let dest = repo.join(".worktrees/public-source");
    let path_env = format!(
        "{}:{}",
        fake_bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let out = Command::new(&env.bin)
        .args([
            "clean-history",
            "--repo",
            &repo.to_string_lossy(),
            "--destination",
            &dest.to_string_lossy(),
            "--confirm",
            "example-owner/fresh-app",
        ])
        .env("REPO_GUARD_CONFIG", &env.config_dir)
        .env("REPO_GUARD_STATE", &env.state_dir)
        .env("PATH", &path_env)
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "clean-history without origin failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(dest.join(".git").is_dir());

    let log = Command::new("git")
        .current_dir(&dest)
        .args(["log", "--format=%ae"])
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&log.stdout).trim(),
        "42+example-owner@users.noreply.github.com"
    );
    let target = Command::new("git")
        .current_dir(&dest)
        .args(["config", "--get", "repoGuard.publicRepository"])
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&target.stdout).trim(),
        "example-owner/fresh-app"
    );
}

#[test]
fn prepare_public_checks_github_description_and_publish_promote_swaps_checkout() {
    let env = Env::new();
    let repo = env.make_repo("demo-promote");
    env.commit_file(&repo, ".gitignore", b".worktrees/\n");
    env.commit_file(&repo, "README.md", b"# Demo\n\nFast local CLI.\n");
    env.commit_file(&repo, "LICENSE", b"MIT\n");
    env.commit_file(&repo, "docs/icon.png", b"\x89PNG\r\n\x1a\nfake-icon");

    let bare = env._tmp.path().join("demo-origin.git");
    fs::create_dir_all(&bare).unwrap();
    env.git(&bare, &["init", "-q", "--bare", "--initial-branch=main"]);

    let state_file = env._tmp.path().join("gh-state.json");
    let bad_desc = "Fast local CLI \u{2014} with an em-dash and way too many extra words so this GitHub About description clearly exceeds one hundred characters.";
    fs::write(
        &state_file,
        serde_json::to_string(&serde_json::json!({
            "private": true,
            "description": bad_desc,
            "scanning": "disabled"
        }))
        .unwrap(),
    )
    .unwrap();

    let fake_bin = env._tmp.path().join("fake-bin-pub");
    fs::create_dir_all(&fake_bin).unwrap();
    let fake_gh = fake_bin.join("gh");
    fs::write(
        &fake_gh,
        format!(
            r#"#!/usr/bin/env python3
import json, sys, pathlib
state_path = pathlib.Path({state:?})
st = json.loads(state_path.read_text())
args = sys.argv[1:]
if args[:2] == ["api", "user"]:
    print(json.dumps({{"login": "example-owner", "id": 42}}))
    sys.exit(0)
if "--method" in args and "PATCH" in args:
    if "visibility=public" in args:
        st["private"] = False
    if "--input" in args:
        body = json.loads(sys.stdin.read())
        if "security_and_analysis" in body:
            st["scanning"] = "enabled"
    state_path.write_text(json.dumps(st))
    print(json.dumps({{"ok": True}}))
    sys.exit(0)
ep = next((a for a in args if a.startswith("repos/")), "")
if ep.endswith("/actions/permissions"):
    print(json.dumps({{"enabled": False}}))
elif ep == "repos/example-owner/demo":
    print(json.dumps({{
        "full_name": "example-owner/demo",
        "private": st["private"],
        "default_branch": "main",
        "description": st["description"],
        "homepage": None,
        "topics": ["cli"],
        "security_and_analysis": {{
            "secret_scanning": {{"status": st["scanning"]}},
            "secret_scanning_push_protection": {{"status": st["scanning"]}}
        }}
    }}))
else:
    print("[]")
"#,
            state = state_file.to_string_lossy()
        ),
    )
    .unwrap();
    fs::set_permissions(&fake_gh, fs::Permissions::from_mode(0o755)).unwrap();

    let path_env = format!(
        "{}:{}",
        fake_bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let clean_dest = repo.join(".worktrees/public-source");

    // 1. Export clean history without remote
    let ch = Command::new(&env.bin)
        .args([
            "clean-history",
            "--repo",
            &repo.to_string_lossy(),
            "--destination",
            &clean_dest.to_string_lossy(),
            "--confirm",
            "example-owner/demo",
        ])
        .env("REPO_GUARD_CONFIG", &env.config_dir)
        .env("REPO_GUARD_STATE", &env.state_dir)
        .env("PATH", &path_env)
        .output()
        .unwrap();
    assert_eq!(
        ch.status.code(),
        Some(0),
        "clean-history stderr={}",
        String::from_utf8_lossy(&ch.stderr)
    );

    let fake_git = fake_bin.join("git");
    fs::write(
        &fake_git,
        format!(
            "#!/bin/sh\nif [ \"$1\" = \"fetch\" ]; then\n  exec /usr/bin/git fetch {bare:?} \"+refs/heads/*:refs/remotes/origin/*\"\nfi\nexec /usr/bin/git \"$@\"\n",
            bare = bare.to_string_lossy()
        ),
    )
    .unwrap();
    fs::set_permissions(&fake_git, fs::Permissions::from_mode(0o755)).unwrap();

    // Push clean copy to local bare repo, then point origin at GitHub URL
    env.git(
        &clean_dest,
        &[
            "-c",
            "core.hooksPath=/dev/null",
            "push",
            "-q",
            &bare.to_string_lossy(),
            "main:refs/heads/main",
        ],
    );
    env.git(
        &clean_dest,
        &[
            "remote",
            "add",
            "origin",
            "https://github.com/example-owner/demo.git",
        ],
    );
    env.git(
        &clean_dest,
        &[
            "fetch",
            "-q",
            &bare.to_string_lossy(),
            "+refs/heads/*:refs/remotes/origin/*",
        ],
    );

    // Approve binary asset in clean checkout
    let ab = Command::new(&env.bin)
        .args([
            "approve-binary",
            "--repo",
            &clean_dest.to_string_lossy(),
            "docs/icon.png",
            "--note",
            "Sample icon",
        ])
        .env("REPO_GUARD_CONFIG", &env.config_dir)
        .env("REPO_GUARD_STATE", &env.state_dir)
        .output()
        .unwrap();
    assert_eq!(ab.status.code(), Some(0));

    // 2. Prove failure on GitHub description with em-dash and > 100 chars
    let bad_prep = Command::new(&env.bin)
        .args([
            "prepare-public",
            "--repo",
            &clean_dest.to_string_lossy(),
            "--json",
            "--strict-public",
        ])
        .env("REPO_GUARD_CONFIG", &env.config_dir)
        .env("REPO_GUARD_STATE", &env.state_dir)
        .env("PATH", &path_env)
        .output()
        .unwrap();
    assert_eq!(
        bad_prep.status.code(),
        Some(1),
        "expected description findings; stdout={} stderr={}",
        String::from_utf8_lossy(&bad_prep.stdout),
        String::from_utf8_lossy(&bad_prep.stderr)
    );
    let bad_json: Value = serde_json::from_slice(&bad_prep.stdout).unwrap();
    let bad_rules: Vec<&str> = bad_json["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["rule"].as_str().unwrap())
        .collect();
    assert!(
        bad_rules.contains(&"github-description-em-dash"),
        "missing em-dash rule: {bad_rules:?}"
    );
    assert!(
        bad_rules.contains(&"github-description-length"),
        "missing length rule: {bad_rules:?}"
    );

    // 3. Fix GitHub description -> prepare-public passes cleanly
    fs::write(
        &state_file,
        serde_json::to_string(&serde_json::json!({
            "private": true,
            "description": "Fast local CLI for Markdown vaults",
            "scanning": "disabled"
        }))
        .unwrap(),
    )
    .unwrap();
    let ok_prep = Command::new(&env.bin)
        .args([
            "prepare-public",
            "--repo",
            &clean_dest.to_string_lossy(),
            "--json",
            "--strict-public",
        ])
        .env("REPO_GUARD_CONFIG", &env.config_dir)
        .env("REPO_GUARD_STATE", &env.state_dir)
        .env("PATH", &path_env)
        .output()
        .unwrap();
    assert_eq!(
        ok_prep.status.code(),
        Some(0),
        "expected clean prepare-public: stdout={} stderr={}",
        String::from_utf8_lossy(&ok_prep.stdout),
        String::from_utf8_lossy(&ok_prep.stderr)
    );

    // The private checkout has a land queue: state that must survive the promotion,
    // a mirror with the old history and a lock for the old path that must not.
    let land_dir = repo.join(".land");
    fs::create_dir_all(land_dir.join("mirror.git")).unwrap();
    fs::write(land_dir.join("queue.db"), "queue").unwrap();
    fs::write(land_dir.join("land_ed25519"), "key").unwrap();
    fs::write(land_dir.join("daemon.lock"), "").unwrap();

    // 4. Record ready review and publish --promote
    let review_html = env._tmp.path().join("review.html");
    fs::write(
        &review_html,
        "<!doctype html><html><body><h1>Review</h1><p>Checked code, README, media, and metadata. Ready for release.</p></body></html>",
    )
    .unwrap();
    let rev = Command::new(&env.bin)
        .args([
            "review",
            "--repo",
            &clean_dest.to_string_lossy(),
            "--decision",
            "ready",
            "--report",
            &review_html.to_string_lossy(),
        ])
        .env("REPO_GUARD_CONFIG", &env.config_dir)
        .env("REPO_GUARD_STATE", &env.state_dir)
        .env("PATH", &path_env)
        .output()
        .unwrap();
    assert_eq!(
        rev.status.code(),
        Some(0),
        "review stderr={}",
        String::from_utf8_lossy(&rev.stderr)
    );

    let pub_out = Command::new(&env.bin)
        .args([
            "publish",
            "--repo",
            &clean_dest.to_string_lossy(),
            "--confirm",
            "example-owner/demo",
            "--promote",
        ])
        .env("REPO_GUARD_CONFIG", &env.config_dir)
        .env("REPO_GUARD_STATE", &env.state_dir)
        .env("PATH", &path_env)
        // Promotion runs `land init`; keep it away from the developer's landd.
        .env("LAND_REGISTRY", env._tmp.path().join("land/repos.toml"))
        .env("LAND_SOCKET", env._tmp.path().join("land/landd.sock"))
        .output()
        .unwrap();
    assert_eq!(
        pub_out.status.code(),
        Some(0),
        "publish --promote failed: stdout={} stderr={}",
        String::from_utf8_lossy(&pub_out.stdout),
        String::from_utf8_lossy(&pub_out.stderr)
    );
    let pub_stdout = String::from_utf8_lossy(&pub_out.stdout);
    assert!(pub_stdout.contains("Public: https://github.com/example-owner/demo"));
    assert!(pub_stdout.contains("Promoted:"));

    // Verify original repo was archived and clean checkout now sits at repo path
    let archive_path = env
        ._tmp
        .path()
        .join("_archive/demo-promote-private-history");
    assert!(
        archive_path.join(".git").is_dir(),
        "archive checkout missing"
    );
    assert!(repo.join(".git").is_dir(), "promoted checkout missing");
    // The land queue moved with the checkout; old-path state was dropped.
    assert!(
        repo.join(".land/queue.db").is_file(),
        "land queue left in the archive"
    );
    assert!(
        repo.join(".land/land_ed25519").is_file(),
        "land signing key left in the archive"
    );
    assert!(
        !repo.join(".land/daemon.lock").exists(),
        "stale land lock carried over"
    );
    assert!(
        !archive_path.join(".land").exists(),
        "archive still holds the land queue"
    );
    // The clean checkout tracks origin.
    let upstream = Command::new("git")
        .current_dir(&repo)
        .args(["rev-parse", "--abbrev-ref", "HEAD@{upstream}"])
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&upstream.stdout).trim(),
        "origin/main"
    );
    let promoted_log = Command::new("git")
        .current_dir(&repo)
        .args(["log", "--format=%ae"])
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&promoted_log.stdout).trim(),
        "42+example-owner@users.noreply.github.com"
    );
    // Verify promoted checkout status reflects clean audit (0 findings, binary approval migrated)
    let st_out = Command::new(&env.bin)
        .args(["status", "--repo", &repo.to_string_lossy()])
        .env("REPO_GUARD_CONFIG", &env.config_dir)
        .env("REPO_GUARD_STATE", &env.state_dir)
        .output()
        .unwrap();
    assert_eq!(st_out.status.code(), Some(0));
    let st_json: Value = serde_json::from_slice(&st_out.stdout).unwrap();
    assert_eq!(st_json["audit"]["findings"].as_array().unwrap().len(), 0);
}

#[test]
fn planned_public_name_wins_over_a_temporary_origin() {
    // A repository staged under a temporary name (origin demo-next) that will be
    // renamed to its planned public name (demo) links to the planned name.
    let env = Env::new();
    let repo = env.make_repo("staged");
    env.git(
        &repo,
        &[
            "remote",
            "add",
            "origin",
            "https://github.com/example-owner/demo-next.git",
        ],
    );
    env.git(
        &repo,
        &["config", "repoGuard.publicRepository", "example-owner/demo"],
    );
    // Both the planned URL and the current (temporary) URL are the repository itself.
    fs::write(
        repo.join("README.md"),
        "git clone https://github.com/example-owner/demo.git\nnow at https://github.com/example-owner/demo-next\n",
    )
    .unwrap();
    env.git(&repo, &["add", "README.md"]);
    let out = Command::new(&env.bin)
        .args([
            "check",
            "--repo",
            &repo.to_string_lossy(),
            "--mode",
            "tracked",
        ])
        .env("REPO_GUARD_CONFIG", &env.config_dir)
        .env("REPO_GUARD_STATE", &env.state_dir)
        .output()
        .unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !text.contains("private-repo-url"),
        "planned public URL flagged: {text}"
    );
}

#[test]
fn cli_version_flag_succeeds_and_prints_package_version() {
    let bin = PathBuf::from(env!("CARGO_BIN_EXE_repo-guard"));
    let out = Command::new(&bin)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("run repo-guard --version");
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.starts_with("repo-guard "),
        "unexpected --version output: {stdout}"
    );
    assert!(
        stdout.contains(env!("CARGO_PKG_VERSION")),
        "missing package version in: {stdout}"
    );
}

#[test]
fn public_repositories_policy_allows_exact_reviewed_urls_and_still_blocks_unlisted() {
    let env = Env::new();
    let policy_path = env.config_dir.join("policy.toml");
    let mut policy = fs::read_to_string(&policy_path).unwrap();
    policy.push_str("\npublic_repositories = [\"example-owner/public-tool\"]\n");
    fs::write(&policy_path, policy).unwrap();

    let repo = env.make_repo("profile");
    env.git(
        &repo,
        &[
            "remote",
            "add",
            "origin",
            "https://github.com/example-owner/profile.git",
        ],
    );
    fs::write(
        repo.join("README.md"),
        "Reviewed public tool: https://github.com/example-owner/public-tool\nClone: https://github.com/example-owner/public-tool.git\n",
    )
    .unwrap();
    env.git(&repo, &["add", "README.md"]);

    let allowed_out = Command::new(&env.bin)
        .args([
            "check",
            "--repo",
            &repo.to_string_lossy(),
            "--mode",
            "tracked",
        ])
        .env("REPO_GUARD_CONFIG", &env.config_dir)
        .env("REPO_GUARD_STATE", &env.state_dir)
        .output()
        .unwrap();
    let allowed_text = format!(
        "{}{}",
        String::from_utf8_lossy(&allowed_out.stdout),
        String::from_utf8_lossy(&allowed_out.stderr)
    );
    assert!(
        !allowed_text.contains("private-repo-url"),
        "reviewed public repository URL should be allowed: {allowed_text}"
    );

    // Prefix-similar or unlisted repos under private_repo_owner MUST still be blocked.
    fs::write(
        repo.join("README.md"),
        "Prefix lookalike: https://github.com/example-owner/public-tool-private\nSecret: https://github.com/example-owner/secret-repo\n",
    )
    .unwrap();
    env.git(&repo, &["add", "README.md"]);

    let blocked_out = Command::new(&env.bin)
        .args([
            "check",
            "--repo",
            &repo.to_string_lossy(),
            "--mode",
            "tracked",
        ])
        .env("REPO_GUARD_CONFIG", &env.config_dir)
        .env("REPO_GUARD_STATE", &env.state_dir)
        .output()
        .unwrap();
    let blocked_text = format!(
        "{}{}",
        String::from_utf8_lossy(&blocked_out.stdout),
        String::from_utf8_lossy(&blocked_out.stderr)
    );
    assert!(
        blocked_text.contains("private-repo-url: README.md:1")
            && blocked_text.contains("private-repo-url: README.md:2"),
        "unlisted and prefix-lookalike repos must still fail: {blocked_text}"
    );
}
