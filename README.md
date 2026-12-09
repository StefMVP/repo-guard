<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/readme/banner-dark.webp">
  <img src="docs/readme/banner-light.webp" width="100%" alt="git commit stops on a GitHub token in settings.py line 3 and shows the rule, file and line, not the value">
</picture>

# repo-guard

Never leak a secret, a client name or a home path to GitHub again. repo-guard stops it before it leaves your machine.

## Why

- **Leaks happen in boring places.** Not only keys in code: a client name in a commit message, your home path in a log, a link to a private repository in an issue.
- **Bad commits stop on your machine.** Git hooks check the staged files, the commit message and each pushed commit.
- **It knows your names, not only keys.** [Betterleaks](https://github.com/betterleaks/betterleaks) finds credentials. Your policy adds private names, domains, email addresses, home paths and links to your other repositories.
- **It checks what you post.** The `gh` wrapper checks pull request, issue, release, repository and gist text before `gh` sends it.
- **It shows where, never what.** Each finding gives the rule, file and line. It never prints the secret, so the warning cannot leak it again.
- **Going public is safe.** `prepare-public` audits all history and GitHub content first. `publish` makes the repository public only after a ready review.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/readme/gates-dark.webp">
  <img src="docs/readme/gates-light.webp" width="100%" alt="Where repo-guard checks: Git hooks on each commit and push, the gh wrapper before gh posts, and a public release only after a ready review">
</picture>

## Quick start

You need Linux or macOS, Rust 1.85 or newer (Cargo) and Git 2.54 or newer. GitHub audits also need an authenticated [GitHub CLI](https://cli.github.com/).

```sh
git clone https://github.com/StefMVP/repo-guard
cd repo-guard
./bin/repo-guard install                     # Betterleaks, ~/.local/bin/repo-guard, example policy
$EDITOR ~/.config/repo-guard/policy.toml     # add your private names
repo-guard enable --global                   # hooks in every repository (private profile)
```

Then commit as usual. A commit with a finding stops and shows the rule, file and line.

To check a repository that is public, or that you will publish, turn on the full check in that clone:

```sh
repo-guard enable --repo path/to/project --profile candidate
```

`install` downloads Betterleaks 1.9.0 and checks its pinned SHA-256 checksum. It links the `public-repo` agent skill into `~/.claude/skills` and `~/.codex/skills` when they exist (`--skills-dir DIR` selects other folders).

## Compared with other tools

| Tool | Credential rules | Live key check | Private names and paths | GitHub text | Platforms |
| --- | --- | --- | --- | --- | --- |
| **repo-guard** | 460+ (Betterleaks) | No | Built-in policy | Before `gh` posts | Linux, macOS |
| [Betterleaks](https://github.com/betterleaks/betterleaks) | 460+ | Opt-in | Custom regex | Scan after posting | Linux, macOS, Windows |
| [TruffleHog](https://github.com/trufflesecurity/trufflehog) | 800+ | Yes | Custom regex | Scan after posting | Linux, macOS, Windows |
| [git-secrets](https://github.com/awslabs/git-secrets) | AWS only | No | Custom regex | No | Linux, macOS, Windows |
| [GitHub secret scanning](https://docs.github.com/en/code-security/secret-scanning/introduction/about-secret-scanning) | 470 | Opt-in | Paid custom regex | Scan after posting | On GitHub |

Use repo-guard to keep your private names and paths out of a repository and its GitHub text, and to make a private repository public after one audit. Use TruffleHog or GitHub secret scanning to find out if a key is live; `publish` turns on GitHub secret scanning, so you can use both.

## Configure

`install` copies the [example policy](examples/policy.toml) to `~/.config/repo-guard/policy.toml` if you have none.

```toml
version = 1
private_terms = ["Northwind"]                 # matches inside longer names: NorthwindCloud
private_words = ["Falcon"]                    # matches FalconBot and falcon_api, not falconry
private_domains = ["northwind.internal"]
private_emails = ["owner@northwind.example"]
private_repo_owner = "example-owner"          # links to this owner's other repositories
# personal_path_patterns: home folder patterns; keep the ones in the example

[public_terms]                                # a private term that one repository may use
"example-owner/northwind-app" = ["Northwind"]

[[public_authors]]                            # reviewed public Git author identities
name = "Northwind"
email = "123+public@users.noreply.github.com"
```

`betterleaks.toml` in the same folder extends the Betterleaks default rules.

| Item | Default location | Change it with |
| --- | --- | --- |
| Policy and scanner rules | `~/.config/repo-guard/` | `REPO_GUARD_CONFIG` or `XDG_CONFIG_HOME` |
| Audits, reviews and approvals | `~/.local/state/repo-guard/` | `REPO_GUARD_STATE` or `XDG_STATE_HOME` |
| Scanner binary | `~/.local/share/repo-guard/betterleaks-1.9.0` | `REPO_GUARD_BINARY` |

Approvals (`approve-finding`, `approve-binary`, author approvals) are keyed by the `origin` URL. All clones, worktrees and land mirrors of one repository on this host share them. A repository without `origin` keeps them per clone. Audits and reviews stay per clone. On first use, approvals under the old per-clone key move to the shared key; the old file stays as `<name>.migrated`.

<details>
<summary><b>Profiles and hooks</b></summary>

| Profile | Checks |
| --- | --- |
| `candidate` | Credentials, private names, domains, emails, repository links, personal and worktree paths, sensitive file and folder names, large files (> 5 MB) and new binary files. Use it for a public repository or one that you will publish. |
| `private` | Credentials, sensitive file and folder names and large files (> 5 MB). Use it for a private repository. |

`enable --global` sets the hooks for all repositories with the `private` profile. A clone with `repoGuard.profile=candidate` gets the full check.

The hooks check the staged files (`pre-commit`), the commit message (`commit-msg`) and each pushed commit (`pre-push`). A finding or a scan error stops the operation. Existing hooks continue to run. `git commit --no-verify` skips them.

To start a new repository that you will publish, set a GitHub noreply author and the candidate hooks in one step:

```sh
repo-guard init --repo path/to/project --target OWNER/REPO
```

To check without a commit:

```sh
repo-guard check --repo .                    # staged files
repo-guard check --repo . --mode history     # all commits
repo-guard check-text notes.md               # any text file; - reads standard input
```

</details>

<details>
<summary><b>Approvals</b></summary>

Each finding prints its fix. To approve a fake test value or a reviewed image:

```sh
repo-guard check --repo . --json
repo-guard approve-finding --repo . --fingerprint HASH --note 'Fake token in a test'
repo-guard approve-binary docs/screen.png docs/demo.webp --repo . --note 'Sample data only'
```

`approve-finding` accepts a credential finding and a Git author name from the audit. `approve-binary` reads the staged file, so run `git add` first. An approval covers only that exact value and source.

For a private name that is the public name of one repository, add it to `[public_terms]`. Remove the other policy findings.

</details>

<details>
<summary><b>Check text before GitHub posts it</b></summary>

The hooks do not see pull request text, comments, release notes or gists. Put the `gh` wrapper first in your `PATH`:

```sh
export PATH="/path/to/repo-guard/shims:$PATH"
```

A finding stops the post:

```text
$ gh pr create --title "Add sync" --body "Tested on build.northwind.internal with Northwind data."
private-name: --body:1
private-domain: --body:1
repo-guard: gh did not post the text. Remove the findings and run the command again.
```

It checks the text and files of `pr`, `issue`, `release`, `repo` and `gist` create and edit commands before `gh` posts them. Text for a public target gets the full check; text for a private target gets the credential check. It does not check `gh api`. It stops `gh repo create` without `--private` or `--internal`, and `gh repo edit --visibility public`: use `repo-guard publish` instead.

</details>

<details>
<summary><b>Publish a private repository</b></summary>

```sh
repo-guard prepare-public --repo path/to/project
repo-guard review --repo path/to/project --decision ready --report review.html
repo-guard publish --repo path/to/project --confirm OWNER/REPO
```

1. `prepare-public` scans all refs, pull request heads, commit metadata, GitHub issues, pull requests, releases, Actions logs and artifacts. It changes nothing on GitHub. It writes a private HTML report with the manual review items next to the audit, outside the repository.
2. `review` records your HTML code review. `ready` needs zero findings. A later change to code, refs, GitHub content or policy needs a new audit.
3. `publish` audits again, makes the repository public only if the result matches the ready review, and turns on GitHub secret scanning and push protection. If it cannot confirm them, the repository becomes private again.

`prepare-public --local-only --target OWNER/REPO` audits only the local history, before the GitHub repository exists. `publish` still needs the full audit.

To publish without the old history, `repo-guard clean-history` makes a copy with one new commit. See `repo-guard clean-history --help`.

To read a README as GitHub shows it, in light and dark mode, before you push:

```sh
repo-guard readme-preview --repo path/to/project --output preview.html
```

The [public-repo skill](skills/public-repo/SKILL.md) gives an agent these steps and the review criteria.

</details>

## Security

- repo-guard supports only GitHub remotes.
- A clean result does not find private names that are not in your policy.
- The audit reads text. Images, the wiki, discussions and Pages need a manual review. The report lists them.

## Develop

```sh
./bin/repo-guard install   # the tests use the real pinned scanner
cargo clippy --all-targets -- -D warnings
cargo test
```

## License

[MIT](LICENSE). Betterleaks is a separate MIT project. repo-guard downloads its release binary and does not include its source.
