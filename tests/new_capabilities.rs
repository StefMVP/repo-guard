//! Prove-failure-first real-binary integration tests for Wave 1 capabilities:
//! 1. `check --mode tracked`
//! 2. Mechanical `readme-check` (zero personal taste)
//! 3. Typed Plugin API v1 runner (`[plugins]` + `~/.config/repo-guard/plugins/` + `--strict-public`)
//! 4. `gh-wrapper` enforcement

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
        self.git(repo, &["-c", "core.hooksPath=/dev/null", "commit", "-qm", &format!("add {rel}")]);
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
    assert!(rules.contains(&"personal-path"), "missing personal-path: {rules:?}");
    assert!(rules.contains(&"private-name"), "missing private-name: {rules:?}");
    assert!(rules.iter().any(|r| r.contains("github")), "missing credential: {rules:?}");

    // Fix tracked file -> prove clean pass
    env.commit_file(&repo, "src/config.txt", b"PATH=/home/example/data\nORG=Acme\n");
    let clean = env.run(&["check", "--repo", &repo_s, "--mode", "tracked", "--json"]);
    assert_eq!(
        clean.status.code(),
        Some(0),
        "expected clean tracked scan, got: {}",
        String::from_utf8_lossy(&clean.stdout)
    );
}

#[test]
fn mechanical_readme_checks_prove_failure_then_pass_clean() {
    let env = Env::new();
    let repo = env.make_repo("readme-repo");

    // Create oversized unapproved asset (> 3 MB) and valid small assets
    let big_bytes = vec![b'X'; 3_200_000];
    env.commit_file(&repo, "docs/huge.png", &big_bytes);
    env.commit_file(&repo, "docs/light.png", b"small-light");
    env.commit_file(&repo, "docs/dark.png", b"small-dark");
    env.commit_file(&repo, "LICENSE", b"MIT\n");

    // Broken local link, missing alt text, oversized asset, picture without dark source, checklist heading
    let bad_readme = "\
# Project

![](docs/light.png)
[broken](docs/does-not-exist.md)
![huge](docs/huge.png)
<picture><img src=\"docs/light.png\" alt=\"Light\"></picture>

## Testing

All tests pass.
";
    env.commit_file(&repo, "README.md", bad_readme.as_bytes());
    let repo_s = repo.to_string_lossy().to_string();

    let bad = env.run(&["readme-check", "--repo", &repo_s, "--json"]);
    assert_eq!(bad.status.code(), Some(1), "expected mechanical readme-check failure");
    let findings: Value = serde_json::from_slice(&bad.stdout).unwrap();
    let rules: Vec<&str> = findings
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["rule"].as_str().unwrap())
        .collect();
    assert!(rules.contains(&"readme-missing-alt"), "missing readme-missing-alt: {rules:?}");
    assert!(rules.contains(&"readme-broken-link"), "missing readme-broken-link: {rules:?}");
    assert!(rules.contains(&"readme-oversized-asset"), "missing readme-oversized-asset: {rules:?}");
    assert!(rules.contains(&"readme-missing-dark-source"), "missing readme-missing-dark-source: {rules:?}");
    assert!(rules.contains(&"readme-checklist"), "missing readme-checklist: {rules:?}");

    // Clean README -> passes with exit 0
    let good_readme = "\
# Project

<picture>
  <source media=\"(prefers-color-scheme: dark)\" srcset=\"docs/dark.png\">
  <img src=\"docs/light.png\" alt=\"Project screenshot\">
</picture>

See [LICENSE](LICENSE).
";
    env.commit_file(&repo, "README.md", good_readme.as_bytes());
    let good = env.run(&["readme-check", "--repo", &repo_s, "--json"]);
    assert_eq!(
        good.status.code(),
        Some(0),
        "expected clean readme-check, got: {}",
        String::from_utf8_lossy(&good.stdout)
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
    assert!(both_rules.contains(&"global/private-rule"), "expected global plugin: {both_rules:?}");
    assert!(both_rules.contains(&"project/readme-rule"), "expected project plugin: {both_rules:?}");

    // --strict-public: user-global plugin MUST be disabled; project plugin stays active
    let strict = env.run(&["readme-check", "--repo", &repo_s, "--json", "--strict-public"]);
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
    let broken = env.run(&["readme-check", "--repo", &repo_s, "--json", "--strict-public"]);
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
        .args(["gh-wrapper", "--", "repo", "create", "example-owner/new-repo"])
        .env("REPO_GUARD_CONFIG", &env.config_dir)
        .env("REPO_GUARD_STATE", &env.state_dir)
        .env("REPO_GUARD_GH", &fake_gh)
        .output()
        .unwrap();
    assert_eq!(blocked_pub.status.code(), Some(1));

    // 2. Private name in PR body blocked
    let blocked_pr = Command::new(&env.bin)
        .args(["gh-wrapper", "--", "pr", "create", "-t", "Update", "-b", "Northwind internal"])
        .env("REPO_GUARD_CONFIG", &env.config_dir)
        .env("REPO_GUARD_STATE", &env.state_dir)
        .env("REPO_GUARD_GH", &fake_gh)
        .output()
        .unwrap();
    assert_eq!(blocked_pr.status.code(), Some(1));

    // 3. Clean PR body forwarded to real gh
    let ok_pr = Command::new(&env.bin)
        .args(["gh-wrapper", "--", "pr", "create", "-t", "Update", "-b", "Clean release notes"])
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
    assert_eq!(ch.status.code(), Some(0), "clean-history stderr={}", String::from_utf8_lossy(&ch.stderr));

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
    env.git(&clean_dest, &["-c", "core.hooksPath=/dev/null", "push", "-q", &bare.to_string_lossy(), "main:refs/heads/main"]);
    env.git(&clean_dest, &["remote", "add", "origin", "https://github.com/example-owner/demo.git"]);
    env.git(&clean_dest, &["fetch", "-q", &bare.to_string_lossy(), "+refs/heads/*:refs/remotes/origin/*"]);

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
    assert!(bad_rules.contains(&"github-description-em-dash"), "missing em-dash rule: {bad_rules:?}");
    assert!(bad_rules.contains(&"github-description-length"), "missing length rule: {bad_rules:?}");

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
    assert_eq!(rev.status.code(), Some(0), "review stderr={}", String::from_utf8_lossy(&rev.stderr));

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
    let archive_path = env._tmp.path().join("_archive/demo-promote-private-history");
    assert!(archive_path.join(".git").is_dir(), "archive checkout missing");
    assert!(repo.join(".git").is_dir(), "promoted checkout missing");
    // The land queue moved with the checkout; old-path state was dropped.
    assert!(repo.join(".land/queue.db").is_file(), "land queue left in the archive");
    assert!(repo.join(".land/land_ed25519").is_file(), "land signing key left in the archive");
    assert!(!repo.join(".land/daemon.lock").exists(), "stale land lock carried over");
    assert!(!archive_path.join(".land").exists(), "archive still holds the land queue");
    // The clean checkout tracks origin.
    let upstream = Command::new("git")
        .current_dir(&repo)
        .args(["rev-parse", "--abbrev-ref", "HEAD@{upstream}"])
        .output()
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&upstream.stdout).trim(), "origin/main");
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
    env.git(&repo, &["remote", "add", "origin", "https://github.com/example-owner/demo-next.git"]);
    env.git(&repo, &["config", "repoGuard.publicRepository", "example-owner/demo"]);
    // Both the planned URL and the current (temporary) URL are the repository itself.
    fs::write(
        repo.join("README.md"),
        "git clone https://github.com/example-owner/demo.git\nnow at https://github.com/example-owner/demo-next\n",
    )
    .unwrap();
    env.git(&repo, &["add", "README.md"]);
    let out = Command::new(&env.bin)
        .args(["check", "--repo", &repo.to_string_lossy(), "--mode", "tracked"])
        .env("REPO_GUARD_CONFIG", &env.config_dir)
        .env("REPO_GUARD_STATE", &env.state_dir)
        .output()
        .unwrap();
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(!text.contains("private-repo-url"), "planned public URL flagged: {text}");
}
