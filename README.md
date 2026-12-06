<p align="center">
  <img src="docs/readme/banner.png" alt="repo-guard stops a commit with a token, a private name and a home path" width="100%">
</p>

<p align="center">
  <b>Keep credentials, private names and personal paths out of Git and GitHub.</b><br>
  Git hooks, a <code>gh</code> wrapper and a release audit for a private repository that you make public.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/license-MIT-3fb950?style=flat-square" alt="MIT license">
  <img src="https://img.shields.io/badge/rust-1.85%2B-dea584?style=flat-square&logo=rust&logoColor=white" alt="Rust 1.85 or newer">
  <img src="https://img.shields.io/badge/git-2.54%2B-f05032?style=flat-square&logo=git&logoColor=white" alt="Git 2.54 or newer">
  <img src="https://img.shields.io/badge/platform-Linux%20%7C%20macOS-8b949e?style=flat-square" alt="Linux and macOS">
</p>

<p align="center">
  <img src="docs/readme/demo.webp" alt="A commit stops on a token, a private name and a home path; after the fix the commit passes" width="100%">
</p>

## Why

- **Stops the leak before the commit.** Hooks check the staged files, the commit message and each pushed commit.
- **Your names, not only keys.** [Betterleaks](https://github.com/betterleaks/betterleaks) finds credentials. Your policy adds private names, domains, email addresses, home paths and links to your other repositories.
- **Shows where, never what.** Each finding gives the rule, file and line. It does not print the matched value.
- **Checks GitHub text.** The `gh` wrapper checks pull request, issue, release, repository and gist text before `gh` posts it.
- **Exact approvals.** Approve a fake test token or a reviewed image. The approval covers only that exact content.
- **A gated public release.** `prepare-public` audits all history and GitHub content. `publish` makes the repository public only after a ready review.

<table>
  <tr>
    <td align="center" width="50%">
      <picture><source media="(prefers-color-scheme: dark)" srcset="docs/readme/commit-dark.png"><img src="docs/readme/commit-light.png" alt="git commit stops on a GitHub token, a private name and a home path"></picture>
      <br><b>Commit check</b><br><sub>Rule, file and line</sub>
    </td>
    <td align="center" width="50%">
      <picture><source media="(prefers-color-scheme: dark)" srcset="docs/readme/gh-dark.png"><img src="docs/readme/gh-light.png" alt="gh pr create stops on a private name and a private domain in the body"></picture>
      <br><b>GitHub text</b><br><sub>Checked before gh posts</sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%">
      <picture><source media="(prefers-color-scheme: dark)" srcset="docs/readme/approve-dark.png"><img src="docs/readme/approve-light.png" alt="check --json gives a fingerprint, approve-finding records it, and the commit passes"></picture>
      <br><b>Approvals</b><br><sub>One exact fake value</sub>
    </td>
    <td align="center" width="50%">
      <picture><source media="(prefers-color-scheme: dark)" srcset="docs/readme/audit-dark.png"><img src="docs/readme/audit-light.png" alt="prepare-public finds a missing license, then passes after the license commit"></picture>
      <br><b>Release audit</b><br><sub>All history, one report</sub>
    </td>
  </tr>
</table>

## Quick start

You need Linux or macOS, Rust 1.85 or newer (Cargo) and Git 2.54 or newer. GitHub audits also need an authenticated [GitHub CLI](https://cli.github.com/).

```sh
git clone https://github.com/StefMVP/repo-guard
cd repo-guard
./bin/repo-guard install                     # Betterleaks, ~/.local/bin/repo-guard, example policy
$EDITOR ~/.config/repo-guard/policy.toml     # add your private names
repo-guard enable --global                   # hooks in every repository (private profile)
```

Then commit as usual. To check a repository that is public, or that you will publish, turn on the full check in that clone:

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
uv run scripts/readme_media.py   # make docs/readme/ from a sample repository
```

## License

[MIT](LICENSE). Betterleaks is a separate MIT project. repo-guard downloads its release binary and does not include its source.
