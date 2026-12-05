"""Local checks and an explicit private-to-public release gate. Python 3.11+."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import tomllib
import readme_preview
import report_html

ROOT = Path(__file__).resolve().parent
CLI = ROOT / 'bin/repo-guard'
EXAMPLES = ROOT / 'examples'
SKILL = ROOT / 'skills/public-repo'
SHIM = ROOT / 'shims/gh'
VERSION = '1.9.0'
HASHES = {
    ('Linux', 'x86_64'): ('linux_x64', 'f8b185a39ffcece2a1ca82bf3a4e7435cd81963ffd16b7a9128daf75f35f6de7'),
    ('Linux', 'aarch64'): ('linux_arm64', '1d39116e0a58dc94574715e2aa12a2dbd5062f193eee3fec011fef6ba06bd13b'),
    ('Darwin', 'arm64'): ('darwin_arm64', '83dd7eaab13d44a1e8e347a17064cdef153a1478db473276d41b38d55613d3f2'),
    ('Darwin', 'x86_64'): ('darwin_x64', '68dfd83458d9e7f90663daa7a81c7f944083b170dae82e4f5f8d0581ed519ef1'),
}


class GuardError(Exception):
    pass


# A public repository keeps GitHub's own credential checks on.
SCANNING = {'secret_scanning': {'status': 'enabled'}, 'secret_scanning_push_protection': {'status': 'enabled'}}


def scanning_off(repository):
    state = repository.get('security_and_analysis') or {}
    return [key for key in SCANNING if (state.get(key) or {}).get('status') != 'enabled']


def run(args, repo=None, data=None, allowed=(0,), env=None):
    # A child gets no terminal input: a prompt must fail, not wait.
    result = subprocess.run([str(arg) for arg in args], cwd=repo, input=data,
                            stdin=subprocess.DEVNULL if data is None else None,
                            capture_output=True, env=env)
    if result.returncode not in allowed:
        # Tool output can contain credentials. Keep it out of hook and CI logs.
        raise GuardError(f'{Path(str(args[0])).name} failed (exit {result.returncode}). No scan result was accepted.')
    return result


def git(repo, *args, allowed=(0,)):
    return run(['git', *args], repo, allowed=allowed).stdout


def repo_root(repo):
    return Path(git(repo, 'rev-parse', '--show-toplevel').decode().strip()).resolve()


def config_dir():
    if os.environ.get('REPO_GUARD_CONFIG'):
        return Path(os.environ['REPO_GUARD_CONFIG'])
    return Path(os.environ.get('XDG_CONFIG_HOME') or Path.home() / '.config') / 'repo-guard'


def policy():
    path = config_dir() / 'policy.toml'
    if not path.is_file():
        raise GuardError(f'No policy at {path}. Run repo-guard install.')
    return tomllib.loads(path.read_text())


def policy_hash():
    digest = hashlib.sha256()
    for item in sorted(config_dir().glob('*.toml')):
        digest.update(item.name.encode() + b'\0' + item.read_bytes())
    digest.update((ROOT / 'repo_guard.py').read_bytes())
    digest.update((ROOT / 'report_html.py').read_bytes())
    for item in sorted(SKILL.rglob('*.md')):
        digest.update(item.relative_to(ROOT).as_posix().encode() + b'\0' + item.read_bytes())
    digest.update(VERSION.encode())
    return digest.hexdigest()


def state_dir(repo):
    identity = str(Path(git(repo, 'rev-parse', '--path-format=absolute', '--git-common-dir').decode().strip()))
    base = Path(os.environ.get('REPO_GUARD_STATE') or
                Path(os.environ.get('XDG_STATE_HOME') or Path.home() / '.local/state') / 'repo-guard')
    directory = base / hashlib.sha256(identity.encode()).hexdigest()[:20]
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    return directory


def save(path, value):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    temporary = path.with_suffix('.new')
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, 'w') as target:
        json.dump(value, target, indent=2)
        target.write('\n')
    temporary.replace(path)


def load(path, default=None):
    return json.loads(path.read_text()) if path.exists() else default


def binary():
    item = Path(os.environ.get('REPO_GUARD_BINARY', Path.home() / f'.local/share/repo-guard/betterleaks-{VERSION}'))
    if not item.is_file() or not os.access(item, os.X_OK):
        raise GuardError('Betterleaks is missing. Run repo-guard install.')
    return item


def install(skill_dirs=None):
    import platform
    import tarfile
    import urllib.request
    target = Path.home() / f'.local/share/repo-guard/betterleaks-{VERSION}'
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if not target.exists():
        selected = HASHES.get((platform.system(), platform.machine()))
        if not selected:
            raise GuardError('No pinned binary for this platform.')
        archive_name, expected = selected
        url = f'https://github.com/betterleaks/betterleaks/releases/download/v{VERSION}/betterleaks_{VERSION}_{archive_name}.tar.gz'
        with urllib.request.urlopen(url, timeout=60) as response:
            data = response.read()
        if hashlib.sha256(data).hexdigest() != expected:
            raise GuardError('Betterleaks download checksum does not match the pinned checksum.')
        with tarfile.open(fileobj=io.BytesIO(data), mode='r:gz') as archive:
            member = next(m for m in archive.getmembers() if m.isfile() and Path(m.name).name == 'betterleaks')
            payload = archive.extractfile(member).read()
        target.write_bytes(payload)
        target.chmod(0o700)
    actual = run([target, 'version']).stdout.decode().strip()
    if actual != VERSION:
        raise GuardError('Installed Betterleaks version does not match the pinned version.')
    # Link the agent skill into each agent skill folder that exists, or only
    # into the folders the user selected.
    if skill_dirs is None:
        skill_dirs = [item for item in (Path.home() / '.claude/skills', Path.home() / '.codex/skills') if item.is_dir()]
    links = [(Path.home() / '.local/bin/repo-guard', CLI)]
    links += [(Path(item).expanduser() / 'public-repo', SKILL) for item in skill_dirs]
    for link, source in links:
        link.parent.mkdir(parents=True, exist_ok=True)
        if link.is_symlink() and link.resolve() == source.resolve():
            continue
        if link.exists() or link.is_symlink():
            raise GuardError(f'Installation path is in use: {link}')
        link.symlink_to(source)
    config = config_dir()
    config.mkdir(parents=True, exist_ok=True, mode=0o700)
    for example in sorted(EXAMPLES.glob('*.toml')):
        if not (config / example.name).exists():
            shutil.copyfile(example, config / example.name)
            (config / example.name).chmod(0o600)
            print(f'Created {config / example.name} from the example.' +
                  (' Add your private names before use.' if example.name == 'policy.toml' else ''))
    print(f'Installed repo-guard and Betterleaks {VERSION}.')
    for link, _ in links[1:]:
        print(f'Linked the public-repo skill at {link}.')


def write_report(repo, audit):
    state = state_dir(repo)
    # Keep private audit HTML outside the candidate repository, next to audit.json.
    destination = state / 'report.html'
    record = load(state / 'review.json', {})
    source = state / 'review.html'
    valid = (record.get('snapshot') == audit['snapshot'] and source.is_file() and
             hashlib.sha256(source.read_bytes()).hexdigest() == record.get('report_sha256'))
    document = report_html.render(audit, source.read_text() if valid else None,
                                  record.get('decision') if valid else None)
    destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    destination.write_text(document)
    destination.chmod(0o600)
    return str(destination)


def finding(rule, path, line=0, commit=''):
    return {'rule': rule, 'path': path, 'line': line, 'commit': commit}


def public_profile(repo):
    return git(repo, 'config', '--get', 'repoGuard.profile', allowed=(0, 1)).strip() == b'candidate'


WORKTREE_PATH_RE = re.compile(
    r'(?<![\w.-])\.worktrees[\\/]+(?!(?:(?:example|sample|demo)(?:[-_][a-z0-9_.-]+)?'
    r'|feature(?:-[ab])?)[\\/])[a-z0-9][a-z0-9_.-]*[\\/]+[a-z0-9_.-]+',
    re.I,
)
GUARD_COMMIT_RE = re.compile(r'guard-commit:([0-9a-f]{40,64})')
HUNK_RE = re.compile(r'@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@')
# Catch real Tailscale tailnet hostnames (e.g. box.tail1234.ts.net) without banning the product name "Tailscale".
TAILSCALE_URL_RE = re.compile(
    r'(?<![A-Za-z0-9_.-])(?!(?:example|sample|placeholder|host|node|myhost|your-host|box)\.)'
    r'[a-z0-9-]+(?:\.[a-z0-9-]+)*\.ts\.net\b',
    re.I,
)


@lru_cache(maxsize=32)
def _compile_privacy_rules(private_terms, private_words, private_domains,
                           private_emails, private_repo_owner, personal_path_patterns):
    rules = []
    if private_terms:
        terms = sorted(private_terms, key=len, reverse=True)
        rules.append(('private-name', re.compile('|'.join(re.escape(t) for t in terms), re.I)))
    # A word needs no letter or digit before it and no lowercase letter or
    # digit after it, so "Falcon" matches "FalconBot" but not "falconry".
    if private_words:
        words = sorted(private_words, key=len, reverse=True)
        rules.append(('private-name',
                      re.compile(r'(?<![A-Za-z0-9])(?:' + '|'.join(re.escape(t) for t in words) + r')(?-i:(?![a-z0-9]))',
                                 re.I)))
    if private_domains:
        domains = sorted(private_domains, key=len, reverse=True)
        rules.append(('private-domain',
                      re.compile(r'(?<![A-Za-z0-9_-])(?:' + '|'.join(re.escape(t) for t in domains) + r')(?![A-Za-z0-9-])',
                                 re.I)))
    rules.append(('private-domain', TAILSCALE_URL_RE))
    if private_emails:
        emails = sorted(private_emails, key=len, reverse=True)
        rules.append(('private-email', re.compile('|'.join(re.escape(t) for t in emails), re.I)))
    if private_repo_owner:
        owner = re.escape(private_repo_owner)
        # Subdomains such as gist.github.com link no repository.
        rules.append(('private-repo-url',
                      re.compile(rf'(?:(?<![\w.-])|(?<=www\.))github\.com[:/]{owner}/[A-Za-z0-9_.-]+', re.I)))
    for item in personal_path_patterns:
        rules.append(('personal-path', re.compile(item, re.I)))
    # A checkout name plus a child path can expose private task and source names
    # even when the policy has no matching brand name. Directory arguments alone
    # are common in tool instructions. Keep explicit documentation placeholders.
    rules.append(('worktree-path', WORKTREE_PATH_RE))
    return tuple(rules)


def privacy(text, path, config=None):
    config = config or policy()
    rules = _compile_privacy_rules(
        tuple(config.get('private_terms', ())),
        tuple(config.get('private_words', ())),
        tuple(config.get('private_domains', ())),
        tuple(config.get('private_emails', ())),
        config.get('private_repo_owner', ''),
        tuple(config.get('personal_path_patterns', ())),
    )
    public_repo = ('github.com/' + config['public_repository']).lower() if config.get('public_repository') else None
    output = []
    seen = set()
    for name, compiled in rules:
        last_pos = 0
        last_line = 1
        for match in compiled.finditer(text):
            if (name == 'private-repo-url' and public_repo and
                match.group().replace('github.com:', 'github.com/').lower().removesuffix('.git') == public_repo):
                continue
            start = match.start()
            last_line += text.count('\n', last_pos, start)
            last_pos = start
            if (name, last_line) not in seen:
                output.append(finding(name, path, last_line))
                seen.add((name, last_line))
    return output


SENSITIVE_DIRS = {'.worktrees', '.claude', 'worktree-archive', '.playwright-cli', '.proof'}
MAX_STAGED_BYTES = 5 * 1024 * 1024
MEDIA_RE = re.compile(r'\.(?:png|jpe?g|gif|webp|pdf|zip|gz|mp4|wav)$', re.I)


def root_ignored_local(repo):
    ignore = repo / '.gitignore'
    if not ignore.is_file():
        return ()
    for line in ignore.read_text(errors='replace').splitlines():
        if line.strip() in ('/local/', 'local/', '/local'):
            return ('local',)
    return ()


def sensitive_name(name, ignored_dirs=()):
    parts = [part.lower() for part in Path(name).parts]
    if any(part in SENSITIVE_DIRS or part in ignored_dirs for part in parts[:-1]):
        return True
    leaf = parts[-1] if parts else ''
    if leaf == '.env' or (leaf.startswith('.env.') and not re.search(r'\.(?:example|sample|template)$', leaf)):
        return True
    return bool(re.search(r'^(?:id_(?:rsa|ed25519|ecdsa)|.*(?:private[-_]?key|credentials)\.(?:pem|key|json)|.*\.(?:p12|pfx))$', leaf))


def public_authors(config):
    return [{'name': item.get('name'), 'email': item.get('email')}
            for item in config.get('public_authors', []) if isinstance(item, dict)]


def scoped_policy(repo=None, target=None):
    config = policy()
    if target:
        config['public_repository'] = target
    elif repo is not None:
        try:
            config['public_repository'] = github_name(repo)
        except GuardError:
            planned = git(repo, 'config', '--get', 'repoGuard.publicRepository', allowed=(0, 1)).decode().strip()
            if planned:
                config['public_repository'] = planned
    # [public_terms] lists private terms that are public names in one target
    # repository, for example a public product that the repository is about.
    repo_key = config.get('public_repository', '')
    public_terms = config.get('public_terms', {})
    allowed = {term.lower() for key, terms in public_terms.items()
               if key.lower() == repo_key.lower() for term in terms} if repo_key else set()
    for key in ('private_terms', 'private_words'):
        config[key] = [term for term in config.get(key, []) if term.lower() not in allowed]
    return config


def scanner(repo, mode, revisions=None, data=None, label='metadata'):
    with tempfile.TemporaryDirectory(prefix='repo-guard-scan-') as directory:
        report = Path(directory) / 'findings.json'
        # The report lives only inside this 0700 temporary directory. Hash the
        # exact value before discarding it; scanner-side redaction would make
        # different credentials share the same exception fingerprint. Never
        # emit this report or the captured scanner output.
        command = [binary(), 'stdin' if data is not None else 'git', '--no-banner',
                   '--ignore-gitleaks-allow', '--validation=false', '--config', config_dir() / 'betterleaks.toml',
                   '--gitleaks-ignore-path', config_dir(),
                   '--report-format', 'json', '--report-path', report]
        if data is None:
            if mode == 'staged':
                command += ['--pre-commit', '--staged']
            else:
                command += ['--log-opts=' + shlex.join(revisions or ['--all', '--full-history', '-m'])]
        result = run(command, repo, data=data, allowed=(0, 1))
        if not report.is_file():
            raise GuardError('Betterleaks did not write its result.')
        raw = json.loads(report.read_text())
        if result.returncode == 1 and not raw:
            raise GuardError('Betterleaks returned a failure without findings.')
        exceptions = load(state_dir(repo) / 'scanner-exceptions.json', {}) if repo else {}
        output = []
        for item in raw:
            name = label if data is not None else item.get('File', '')
            # Bind an exception to its rule, source and exact value. A changed
            # credential on the same line must never inherit a test-data exception.
            fingerprint = hashlib.sha256('\0'.join([item['RuleID'], name, item['Secret']]).encode()).hexdigest()
            if fingerprint in exceptions:
                continue
            record = finding(item['RuleID'], name, item.get('StartLine', 0), item.get('Commit', ''))
            record['fingerprint'] = fingerprint
            output.append(record)
        return output


def privacy_history(text, config):
    output = []
    commit = ''
    path = 'commit message'
    old_line = new_line = 0
    in_diff = False
    chunk_lines = []
    chunk_numbers = []

    def flush():
        if not chunk_lines:
            return
        for item in privacy('\n'.join(chunk_lines), path, config):
            item.update(line=chunk_numbers[item['line'] - 1], commit=commit)
            output.append(item)
        chunk_lines.clear()
        chunk_numbers.clear()

    for line in text.splitlines():
        if line.startswith('guard-commit:') and GUARD_COMMIT_RE.fullmatch(line):
            flush()
            commit = line.split(':', 1)[1]
            path = 'commit message'
            in_diff = False
            continue
        if line.startswith('diff --git '):
            flush()
            in_diff = True
            old_line = new_line = 0
            continue
        if line.startswith('--- a/'):
            flush()
            path = line[6:]
            continue
        if line.startswith('+++ b/'):
            flush()
            path = line[6:]
            for item in privacy(path, 'Git path', config):
                item['commit'] = commit
                output.append(item)
            continue
        if line.startswith('@@ '):
            hunk = HUNK_RE.match(line)
            if hunk:
                old_line, new_line = map(int, hunk.groups())
                continue
        number = 0
        content = line
        if in_diff:
            if line.startswith('+'):
                number = new_line
                new_line += 1
            elif line.startswith('-'):
                # A removed line is already in an earlier commit; that commit's added line is the finding.
                old_line += 1
                continue
            elif line.startswith(' '):
                number = new_line
                new_line += 1
                old_line += 1
            else:
                continue
            content = line[1:]
        chunk_lines.append(content)
        chunk_numbers.append(number)
    flush()
    return output


def binary_approved(repo, blob):
    return blob in load(state_dir(repo) / 'binary-reviews.json', {})


def staged_blobs(repo, names):
    if not names:
        return []
    index = git(repo, '--literal-pathspecs', 'ls-files', '--stage', '-z', '--', *[os.fsdecode(name) for name in names])
    objects = {}
    for entry in index.split(b'\0'):
        if not entry:
            continue
        metadata, name = entry.split(b'\t', 1)
        _, object_id, stage = metadata.split()
        if stage != b'0':
            raise GuardError('Resolve index conflicts before the scan.')
        objects[name] = object_id
    request = b'\n'.join(objects[name] for name in names) + b'\n'
    data = run(['git', 'cat-file', '--batch'], repo, data=request).stdout
    stream = io.BytesIO(data)
    output = []
    for name in names:
        header = stream.readline().split()
        if len(header) != 3 or header[1] != b'blob':
            raise GuardError('A changed non-file Git entry needs a separate review.')
        size = int(header[2])
        content = stream.read(size)
        if len(content) != size or stream.read(1) != b'\n':
            raise GuardError('Git did not return the complete staged file.')
        output.append((os.fsdecode(name), content))
    return output


def tag_metadata(repo, object_id):
    output = []
    while git(repo, 'cat-file', '-t', object_id).strip() == b'tag':
        value = git(repo, 'cat-file', 'tag', object_id)
        output.append(value)
        object_id = value.splitlines()[0].removeprefix(b'object ').decode()
        if not re.fullmatch(r'[0-9a-f]{40}|[0-9a-f]{64}', object_id):
            raise GuardError('A tag has an invalid target object.')
    return b'\n'.join(output)


def author_findings(repo, options, config):
    raw = git(repo, 'log', *options, '-z', '--format=%H%x00%an%x00%ae', '--no-ext-diff')
    try:
        fields = raw.decode().split('\0')
    except UnicodeError:
        raise GuardError('Cannot decode Git author fields exactly.') from None
    if fields[-1] != '' or (len(fields) - 1) % 3:
        raise GuardError('Cannot read Git author fields completely.')
    approvals = load(state_dir(repo) / 'author-approvals.json', {})
    configured = public_authors(config)
    output, identities = [], {}
    for offset in range(0, len(fields) - 1, 3):
        commit, name, email = fields[offset:offset + 3]
        identity = {'name': name, 'email': email}
        fingerprint = hashlib.sha256(b'Git author name\0' +
                                     json.dumps(identity, sort_keys=True).encode()).hexdigest()
        for item in privacy(name, 'Git author name', config):
            if item['rule'] == 'private-name':
                if identity in configured or approvals.get(fingerprint, {}).get('identity') == identity:
                    continue
                item['fingerprint'] = fingerprint
                identities[fingerprint] = identity
            item['commit'] = commit
            output.append(item)
        for item in privacy(email, 'Git author email', config):
            item['commit'] = commit
            output.append(item)
    return output, identities


def staged_large_files(repo, names):
    if not names:
        return []
    index = git(repo, '--literal-pathspecs', 'ls-files', '--stage', '-z', '--', *[os.fsdecode(name) for name in names])
    objects = {}
    for entry in index.split(b'\0'):
        if not entry:
            continue
        metadata, name = entry.split(b'\t', 1)
        _, object_id, stage = metadata.split()
        if stage != b'0':
            raise GuardError('Resolve index conflicts before the scan.')
        objects[name] = object_id
    request = b'\n'.join(objects[name] for name in names) + b'\n'
    meta = run(['git', 'cat-file', '--batch-check=%(objecttype) %(objectsize)'], repo, data=request).stdout.splitlines()
    output = []
    for name, line in zip(names, meta):
        parts = line.split()
        if len(parts) == 2 and parts[0] == b'blob' and int(parts[1]) > MAX_STAGED_BYTES:
            blob = hashlib.sha256(git(repo, 'cat-file', 'blob', objects[name].decode())).hexdigest()
            if not binary_approved(repo, blob):
                output.append(finding('large-file', os.fsdecode(name)))
    return output


def check(repo, mode, revisions=None, config=None):
    public = public_profile(repo)
    config = config or scoped_policy(repo)
    ignored_dirs = root_ignored_local(repo)
    if mode == 'staged':
        names = [name for name in git(repo, 'diff', '--cached', '--name-only', '--diff-filter=ACMRT', '-z').split(b'\0') if name]
        if not names:
            binary()
            return []
        output = scanner(repo, mode, revisions)
        contents = staged_blobs(repo, names) if public else [(os.fsdecode(name), b'') for name in names]
        if not public:
            output += staged_large_files(repo, names)
        for name, content in contents:
            if sensitive_name(name, ignored_dirs):
                output.append(finding('sensitive-filename', name))
            if public:
                output += privacy(name, 'staged path', config)
                blob = hashlib.sha256(content).hexdigest()
                if b'\0' in content:
                    if not binary_approved(repo, blob):
                        output.append(finding('binary-review', name))
                else:
                    if len(content) > MAX_STAGED_BYTES and not binary_approved(repo, blob):
                        output.append(finding('large-file', name))
                    output += privacy(content.decode(errors='replace'), name, config)
    else:
        output = scanner(repo, mode, revisions)
        options = revisions or ['--all', '--full-history', '-m']
        # Refs and tags come first. A marker line starts each commit's metadata.
        ref_metadata = git(repo, 'for-each-ref', '--format=%(refname)')
        if revisions is None:
            tags = git(repo, 'for-each-ref', '--format=%(objecttype) %(objectname)', 'refs/tags')
            for tag in tags.splitlines():
                kind, object_id = tag.split()
                if kind == b'tag':
                    ref_metadata += tag_metadata(repo, object_id.decode()) + b'\n'
        ref_text = ref_metadata.decode(errors='replace')
        raw_log = git(repo, '-c', 'core.quotePath=false', 'log', *options,
                      '--format=%x1e%H%x1f%an <%ae>%x1f%B%x1f', '--name-only', '--no-ext-diff').decode(errors='replace')
        meta_parts = [ref_text]
        priv_parts = [ref_text] if public else None
        sensitive_history = []
        for record in raw_log.split('\x1e'):
            if not record:
                continue
            sha, author, rest = record.split('\x1f', 2)
            body, files_raw = rest.rsplit('\x1f', 1)
            meta_parts.append(f'guard-commit:{sha}\n{body}\n{author}{files_raw}')
            if public:
                priv_parts.append(f'guard-commit:{sha}\n{body}\n{files_raw}')
                offset = f'{body}\n{author}'.count('\n') + 1
                for idx, name in enumerate(files_raw.splitlines()):
                    if name and sensitive_name(name, ignored_dirs):
                        sensitive_history.append(finding('sensitive-filename-history', name, offset + idx, sha))
        text = ''.join(meta_parts)
        found = scanner(repo, mode, data=text.encode(), label='commit metadata')
        if public:
            patch = git(repo, '-c', 'core.quotePath=false', 'log', *options, '-p',
                        '--format=guard-commit:%H%n%B', '--no-ext-diff', '--no-textconv')
            output += privacy_history(patch.decode(errors='replace'), config)
            priv_text = ''.join(priv_parts)
            output += metadata_sources(privacy(priv_text, 'commit metadata', config), priv_text)
            output += author_findings(repo, options, config)[0]
            output += sensitive_history
        output += metadata_sources(found, text)
    # Keep the report small without hiding distinct locations.
    return list({json.dumps(item, sort_keys=True): item for item in output}.values())


def metadata_sources(findings, text):
    """Give each metadata finding its commit and its line in that commit's metadata."""
    sources = []
    commit, start = '', 0
    for number, line in enumerate(text.splitlines(), 1):
        marker = GUARD_COMMIT_RE.fullmatch(line) if line.startswith('guard-commit:') else None
        if marker:
            commit, start = marker[1], number
        sources.append((commit, number - start))
    for item in findings:
        if 0 < item['line'] <= len(sources):
            commit, line = sources[item['line'] - 1]
            item.update(commit=commit, line=line)
            if item['path'] == 'commit metadata' and not commit:
                item['path'] = 'ref and tag metadata'
    return findings


EVENTS = {'pre-commit': 'staged', 'commit-msg': 'message', 'pre-push': 'push'}


def require_git_hooks(repo=None):
    version = run(['git', '--version'], repo).stdout.decode()
    numbers = re.search(r'(\d+)\.(\d+)', version)
    if not numbers or tuple(map(int, numbers.groups())) < (2, 54):
        raise GuardError('Hook installation needs Git 2.54 or newer. Existing hooks were preserved.')


def enable(repo, profile, allow_private=False):
    require_git_hooks(repo)
    if profile == 'private' and public_profile(repo) and not allow_private:
        raise GuardError('This checkout has the candidate profile. Add --allow-private to lower it to private.')
    git(repo, 'config', '--local', 'repoGuard.profile', profile)
    for event in EVENTS:
        key = 'hook.repo-guard-' + event
        git(repo, 'config', '--local', key + '.event', event)
        git(repo, 'config', '--local', key + '.command', shlex.join([str(CLI), 'hook', event]))
    return {'profile': profile, 'hooks': list(EVENTS)}


def enable_global():
    require_git_hooks()
    for event in EVENTS:
        key = 'hook.repo-guard-' + event
        run(['git', 'config', '--global', key + '.event', event])
        run(['git', 'config', '--global', key + '.command', shlex.join([str(CLI), 'hook', event])])
    return {'scope': 'global', 'default_profile': 'private', 'hooks': list(EVENTS)}


def pushed_blob_findings(repo, revisions):
    """Check outgoing blobs for unapproved large or binary files on pre-push."""
    raw = git(repo, 'log', *revisions, '--diff-filter=AMCR', '--raw', '--no-abbrev',
              '--format=guard-commit:%H', '-z')
    entries, seen = [], set()
    tokens = iter(raw.split(b'\0'))
    commit = ''
    for token in tokens:
        token = token.lstrip(b'\n')
        if not token:
            continue
        if token.startswith(b'guard-commit:'):
            commit = token[13:].decode()
            continue
        if token.startswith(b':'):
            fields = token.decode(errors='replace').split()
            status = fields[4] if len(fields) >= 5 else ''
            path = os.fsdecode(next(tokens, b''))
            if status.startswith(('R', 'C')):
                path = os.fsdecode(next(tokens, b''))
            if len(fields) >= 4 and fields[1] in ('100644', '100755') and set(fields[3]) != {'0'}:
                oid = fields[3]
                if (oid, path) not in seen:
                    seen.add((oid, path))
                    entries.append((commit, oid, path))
    if not entries:
        return []
    public = public_profile(repo)
    oids = list(dict.fromkeys(oid for _, oid, _ in entries))
    request = ('\n'.join(oids) + '\n').encode()
    meta = run(['git', 'cat-file', '--batch-check=%(objecttype) %(objectsize)'], repo, data=request).stdout.splitlines()
    sizes = {}
    for oid, line in zip(oids, meta):
        parts = line.split()
        if len(parts) == 2 and parts[0] == b'blob':
            sizes[oid] = int(parts[1])
    to_read = [oid for oid in oids if oid in sizes and (public or sizes[oid] > MAX_STAGED_BYTES)]
    if not to_read:
        return []
    approved = load(state_dir(repo) / 'binary-reviews.json', {})
    batch_req = ('\n'.join(to_read) + '\n').encode()
    stream = io.BytesIO(run(['git', 'cat-file', '--batch'], repo, data=batch_req).stdout)
    blob_info = {}
    for oid in to_read:
        header = stream.readline().split()
        if len(header) != 3 or header[1] != b'blob':
            raise GuardError('Git did not return the pushed file.')
        size = int(header[2])
        content = stream.read(size)
        if len(content) != size or stream.read(1) != b'\n':
            raise GuardError('Git did not return the complete pushed file.')
        blob_info[oid] = (hashlib.sha256(content).hexdigest(), b'\0' in content, size)
    output = []
    for commit, oid, path in entries:
        if oid not in blob_info:
            continue
        digest, is_bin, size = blob_info[oid]
        if digest in approved:
            continue
        if public and is_bin:
            output.append(finding('binary-review', path, 0, commit))
        elif size > MAX_STAGED_BYTES:
            output.append(finding('large-file', path, 0, commit))
    return output


def hook(repo, event, args, stdin):
    if event == 'pre-commit':
        return check(repo, 'staged')
    if event == 'commit-msg':
        if not args:
            raise GuardError('Commit message path is missing.')
        data = Path(args[0]).read_bytes()
        result = scanner(repo, 'staged', data=data, label='commit message')
        return result + (privacy(data.decode(errors='replace'), 'commit message', scoped_policy(repo)) if public_profile(repo) else [])
    if len(args) < 2:
        raise GuardError('Push remote arguments are missing.')
    for line in stdin.decode().splitlines():
        fields = line.split()
        if len(fields) != 4:
            raise GuardError('Push update format is invalid.')
        _, local, _, remote = fields
        if not all(re.fullmatch(r'[0-9a-f]{40}|[0-9a-f]{64}', sha) for sha in (local, remote)):
            raise GuardError('Push object ID is invalid.')
    # Scan each update on its own: a new ref's --not must not exclude another ref.
    output = []
    for line in stdin.decode().splitlines():
        _, local, _, remote = line.split()
        if set(local) == {'0'}:
            continue
        opts = [f'{remote}..{local}'] if set(remote) != {'0'} else [local, '--not', '--remotes=' + args[0]]
        output += check(repo, 'history', revisions=opts)
        output += pushed_blob_findings(repo, opts)
        annotation = tag_metadata(repo, local)
        if annotation:
            output += scanner(repo, 'history', data=annotation, label='tag metadata')
            if public_profile(repo):
                output += privacy(annotation.decode(errors='replace'), 'tag metadata', scoped_policy(repo))
    return output


def require_clean(repo):
    if git(repo, 'status', '--porcelain', '--untracked-files=normal').strip():
        raise GuardError('Commit or remove pending work before the public release audit.')


def clean_history(repo, destination, confirm):
    """Copy the current tracked tree into one new commit, only on request."""
    require_clean(repo)
    name = github_name(repo)
    if confirm.lower() != name.lower():
        raise GuardError('Confirm the source OWNER/REPO for the requested history removal.')
    if not gh_json(repo, 'repos/' + name)['private']:
        raise GuardError('This first-release command requires a private source repository.')
    destination = destination.absolute()
    if destination.exists() or destination.is_symlink():
        raise GuardError('Use a new destination directory for the clean history.')
    destination = destination.resolve()
    # A nested checkout must be in the source's ignored workspace directory.
    if repo in destination.parents:
        workspaces = repo / '.worktrees'
        if (not destination.is_relative_to(workspaces) or
                run(['git', 'check-ignore', '-q', '--', '.worktrees/'], repo, allowed=(0, 1)).returncode):
            raise GuardError('Use an ignored .worktrees directory or a separate destination.')
    entries = []
    for entry in git(repo, 'ls-tree', '-rz', 'HEAD').split(b'\0'):
        if not entry:
            continue
        metadata, filename = entry.split(b'\t', 1)
        mode, kind, _ = metadata.split()
        if kind != b'blob' or mode not in (b'100644', b'100755', b'120000'):
            raise GuardError('Review submodules separately before making a clean release copy.')
        parts = Path(os.fsdecode(filename))
        if parts.is_absolute() or '..' in parts.parts or any(part.lower() == '.git' for part in parts.parts):
            raise GuardError('A tracked path cannot be copied into the release checkout.')
        entries.append((filename, mode))
    blobs = dict(staged_blobs(repo, [filename for filename, _ in entries]))
    identity = gh_json(repo, 'user')
    login = identity['login']
    email = f'{identity["id"]}+{login}@users.noreply.github.com'
    destination.mkdir(parents=True, mode=0o700)
    git(destination, 'init', '-q', '--initial-branch=main')
    # Local excludes, such as tool folders of this machine, apply to the copy too.
    exclude = Path(git(repo, 'rev-parse', '--git-path', 'info/exclude').decode().strip())
    exclude = exclude if exclude.is_absolute() else repo / exclude
    if exclude.is_file():
        (destination / '.git/info/exclude').write_text(exclude.read_text())
    for filename, mode in entries:
        target = destination / os.fsdecode(filename)
        target.parent.mkdir(parents=True, exist_ok=True)
        content = blobs[os.fsdecode(filename)]
        if mode == b'120000':
            target.symlink_to(os.fsdecode(content))
        else:
            target.write_bytes(content)
            target.chmod(0o755 if mode == b'100755' else 0o644)
    # Add only the original tracked paths, including files now covered by an
    # ignore rule. Ignored and untracked source files are never copied.
    for offset in range(0, len(entries), 100):
        git(destination, '--literal-pathspecs', 'add', '-f', '--',
            *[os.fsdecode(filename) for filename, _ in entries[offset:offset + 100]])
    tree = git(destination, 'write-tree').strip()
    if tree != git(repo, 'rev-parse', 'HEAD^{tree}').strip():
        raise GuardError('The release tree differs from the source. Inspect the new copy before use.')
    git(destination, 'config', 'user.name', login)
    git(destination, 'config', 'user.email', email)
    # commit-tree has no parent argument and does not copy old Git objects,
    # refs, messages, author identities, remotes or repository configuration.
    identity_env = dict(os.environ, GIT_AUTHOR_NAME=login, GIT_AUTHOR_EMAIL=email,
                        GIT_COMMITTER_NAME=login, GIT_COMMITTER_EMAIL=email)
    commit = run(['git', '-c', 'commit.gpgsign=false', 'commit-tree', tree.decode(), '-m', 'Initial commit'],
                 destination, env=identity_env).stdout.strip()
    git(destination, 'update-ref', 'refs/heads/main', commit.decode())
    enable(destination, 'candidate')
    record = {'source_repository': name, 'source_head': git(repo, 'rev-parse', 'HEAD').decode().strip(),
              'destination': str(destination), 'head': commit.decode(), 'tracked_files': len(entries),
              'needs_release_review': True}
    save(state_dir(destination) / 'clean-source.json', record)
    return record


def github_name(repo):
    remote = git(repo, 'remote', 'get-url', 'origin').decode().strip()
    match = re.fullmatch(r'(?:https://github\.com/|git@github\.com:)([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?', remote)
    if not match:
        raise GuardError('origin must be a GitHub repository URL without credentials.')
    return match.group(1)


def gh_json(repo, endpoint, pages=False):
    args = ['gh', 'api', endpoint]
    if pages:
        args += ['--paginate', '--slurp']
    return json.loads(run(args, repo).stdout)


def github_surface(repo):
    name = github_name(repo)
    result = {'repository': gh_json(repo, 'repos/' + name), 'resources': {}}
    # This request-scoped credential is neither public content nor stable metadata.
    result['repository'].pop('temp_clone_token', None)
    result['actions_permissions'] = gh_json(repo, f'repos/{name}/actions/permissions')
    if not isinstance(result['actions_permissions'], dict) or type(result['actions_permissions'].get('enabled')) is not bool:
        raise GuardError('Cannot read GitHub Actions status.')
    resource_names = ('issues?state=all', 'issues/comments', 'pulls/comments', 'comments', 'releases',
                      'actions/runs', 'actions/artifacts')
    with ThreadPoolExecutor(max_workers=6) as pool:
        resource_futures = {
            resource: pool.submit(
                gh_json, repo,
                f'repos/{name}/{resource}{"&" if "?" in resource else "?"}per_page=100', True)
            for resource in resource_names}
        for resource in resource_names:
            result['resources'][resource] = resource_futures[resource].result()
        # Review summaries are not review comments; read them for each pull request.
        pulls = [item['number'] for page in result['resources']['issues?state=all'] for item in page
                 if 'pull_request' in item]
        review_futures = {
            str(number): pool.submit(gh_json, repo, f'repos/{name}/pulls/{number}/reviews?per_page=100', True)
            for number in pulls}
        result['resources']['pulls/reviews'] = {
            key: future.result() for key, future in review_futures.items()}
    return result


def snapshot(repo, surface):
    parts = [git(repo, 'rev-parse', 'HEAD'), git(repo, 'for-each-ref', '--format=%(refname) %(objectname)'),
             git(repo, 'config', '--get', 'repoGuard.publicRepository', allowed=(0, 1)),
             policy_hash().encode(), json.dumps(surface, sort_keys=True).encode(),
             json.dumps(load(state_dir(repo) / 'scanner-exceptions.json', {}), sort_keys=True).encode(),
             json.dumps(load(state_dir(repo) / 'binary-reviews.json', {}), sort_keys=True).encode(),
             json.dumps(load(state_dir(repo) / 'author-approvals.json', {}), sort_keys=True).encode()]
    return hashlib.sha256(b'\0'.join(parts)).hexdigest()


def surface_text(value, approved=()):
    """Join GitHub text. Skip commit identities that match an approved Git author."""
    if isinstance(value, dict):
        if {'name': value.get('name'), 'email': value.get('email')} in approved:
            return ''
        return '\n'.join(surface_text(item, approved) for item in value.values())
    if isinstance(value, list):
        return '\n'.join(surface_text(item, approved) for item in value)
    return value if isinstance(value, str) else ''


def archive_text(data):
    import zipfile
    # Read entries in memory. Never extract archive paths into the filesystem.
    result = []
    total = 0
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            for entry in archive.infolist():
                total += entry.file_size
                if total > 64 * 1024 * 1024:
                    raise GuardError('A GitHub archive is too large for this audit. Review or remove it first.')
                if not entry.is_dir():
                    content = archive.read(entry)
                    if b'\0' in content:
                        raise GuardError('A GitHub archive contains binary data. Review or remove it first.')
                    result.append(entry.filename.encode() + b'\n' + content)
    except (zipfile.BadZipFile, RuntimeError) as error:
        raise GuardError('A GitHub archive could not be read completely.') from error
    return b'\n'.join(result)


MANUAL_SURFACES = ['Architecture, configuration and comments: prefer code, lint and real tests',
                   'Configuration and portability: hardcoded identities, paths, hosts, tools and tunable numbers',
                   'README: concise user tasks; no audit narration or development checklist',
                   'GitHub description, relevant topics and optional website',
                   'Useful screenshots or example output with public sample data',
                   'License and contribution rights',
                   'Local check evidence, installation and package contents; Actions may stay disabled',
                   'Images and historical media', 'Wiki, discussions, attachments, and Pages']

# Values that a new user can need to change. The list is a review aid, not a
# blocking finding: the reviewer keeps, infers, configures or documents each one.
SETTING_END = r'''[^\s'"`<>()\[\]{},;]'''
SETTINGS = [
    ('path', rf'(?<![\w.:/~$-])/(?:home|Users|opt|etc|var|srv|mnt|media|tmp|root|usr/local)(?:/{SETTING_END}*)*'),
    ('path', r'''(?<![\w])[A-Za-z]:\\[^\s'"<>]+'''),
    ('home-path', rf'(?:~|\$HOME|\$\{{HOME\}})/{SETTING_END}+'),
    ('home-path', r'''Path\.home\(\)\s*/\s*f?(['"])[^'"]+\1|expanduser\(\s*(['"])[^'"]+\2\)|os\.homedir\(\)'''),
    ('host', r'\b(?:localhost|127\.0\.0\.1|0\.0\.0\.0)\b'),
    ('host', r'\b(?:[a-z0-9-]+\.)+(?:local|lan|internal|home\.arpa|ts\.net)\b'),
    ('host', r'\b(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}\b'),
    ('url', r'''https?://[^\s'"`<>)\]},]+'''),
    ('email', r'(?<![\w.+:/-])[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b'),
    ('command', r'''\b(?:run|call|check_call|check_output|Popen|spawn|spawnSync|execFile|execFileSync|Command|execa)\(\s*\[?\s*['"]([\w.+-]+)['"]'''),
    ('constant', r'''^(?:export\s+)?(?:const\s+|readonly\s+|static\s+|final\s+)*([A-Z][A-Z0-9_]{2,})\s*(?::[^=\n]+)?=\s*['"\[{(\d-]'''),
    ('number', r'''(?i)\b(\w*(?:timeout|limit|max|min|size|port|retries|retry|interval|delay|ttl|threshold|batch|depth|days|hours|minutes|seconds|workers|jobs|concurrency)\w*)['"]?\s*[:=]\s*(\d[\d_.]*)\b(?!\s*\*)'''),
    ('number', r'\b\d+(?:\s*\*\s*1024)+\b'),
]
DOCUMENTATION_SETTINGS = {'path', 'home-path', 'host'}
DOCUMENTATION = re.compile(r'\.(?:md|markdown|rst|txt|adoc)$|(?:^|/)(?:LICEN[CS]E|COPYING|NOTICE)[^/]*$', re.I)
NOT_SETTINGS = re.compile(r'(?:^|/)(?:tests?|testdata|fixtures|__tests__|spec|vendor|node_modules)/|'
                          r'(?:^|/)(?:test_[^/]*|[^/]*_test\.[^/]+|[^/]*\.(?:test|spec)\.[^/]+|conftest\.py)$|'
                          r'(?:^|/)(?:go\.sum|[^/]*\.lock|package-lock\.json|pnpm-lock\.yaml)$', re.I)


def tree_files(repo, revision='HEAD', limit=1024 * 1024):
    entries = []
    for entry in git(repo, 'ls-tree', '-rzl', revision).split(b'\0'):
        if not entry:
            continue
        metadata, name = entry.split(b'\t', 1)
        mode, _, object_id, size = metadata.split()
        if mode in (b'100644', b'100755') and int(size) <= limit:
            entries.append((os.fsdecode(name), object_id))
    if not entries:
        return []
    stream = io.BytesIO(run(['git', 'cat-file', '--batch'], repo,
                            data=b'\n'.join(item for _, item in entries) + b'\n').stdout)
    output = []
    for name, _ in entries:
        size = int(stream.readline().split()[2])
        output.append((name, stream.read(size)))
        stream.read(1)
    return output


def setting_value(kind, match):
    if kind in ('command', 'constant'):
        return match.group(1)
    if kind == 'number' and match.lastindex == 2:
        return f'{match.group(1)}={match.group(2)}'
    value = match.group()
    if kind == 'url':
        # Keep the service location only. User information and query values
        # can hold credentials, and this list prints its values.
        value = re.sub(r'^(https?://)[^/@\s]*@', r'\1', value).split('?', 1)[0].split('#', 1)[0]
    return value[:160]


def configuration(repo):
    found = {}
    for name, content in tree_files(repo):
        if NOT_SETTINGS.search(name) or b'\0' in content:
            continue
        documentation = bool(DOCUMENTATION.search(name))
        for number, line in enumerate(content.decode(errors='replace').splitlines(), 1):
            for kind, pattern in SETTINGS:
                if documentation and kind not in DOCUMENTATION_SETTINGS:
                    continue
                for match in re.finditer(pattern, line):
                    value = setting_value(kind, match)
                    item = found.setdefault((kind, value), {'kind': kind, 'value': value, 'path': name,
                                                            'line': number, 'count': 0})
                    item['count'] += 1
    order = list(dict.fromkeys(kind for kind, _ in SETTINGS))
    return sorted(found.values(), key=lambda item: (order.index(item['kind']), item['path'], item['line']))


def prepare(repo, local_only=False, target=None):
    require_clean(repo)
    if target and not local_only:
        raise GuardError('--target is for a local-only audit before repository creation.')
    if target and not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+', target):
        raise GuardError('Use an exact OWNER/REPO as the planned target.')
    if git(repo, 'rev-parse', '--is-shallow-repository').strip() == b'true':
        raise GuardError('Full history is required. Fetch the complete repository before this audit.')
    current = git(repo, 'config', '--get', 'repoGuard.profile', allowed=(0, 1)).decode().strip()
    if local_only:
        source = load(state_dir(repo) / 'clean-source.json', {})
        name = target or source.get('source_repository')
        if not name:
            try:
                name = github_name(repo)
            except GuardError as exc:
                raise GuardError(
                    'No origin remote found. Pass --target OWNER/REPO for a local-only audit before repository creation.'
                ) from exc
        git(repo, 'config', '--local', 'repoGuard.publicRepository', name)
        surface = {'repository': {'full_name': name, 'private': None},
                   'resources': {}, 'scope': 'local'}
    else:
        git(repo, 'fetch', '--prune', '--tags', 'origin',
            '+refs/heads/*:refs/remotes/origin/*', '+refs/pull/*/head:refs/repo-guard/pr/*')
        surface = github_surface(repo)
    # A private repository gets the private profile, so cleanup commits that
    # still hold private names can land. clean-history and publish turn on candidate.
    enable(repo, current or ('private' if surface['repository']['private'] is True else 'candidate'))
    config = scoped_policy(repo)
    if local_only:
        config['public_repository'] = surface['repository']['full_name']
    output = check(repo, 'history', config=config)
    approved = public_authors(config) + [item['identity'] for item in load(state_dir(repo) / 'author-approvals.json', {}).values()]
    metadata = surface_text(surface, approved).encode()
    output += scanner(repo, 'history', data=metadata, label='GitHub metadata')
    output += privacy(metadata.decode(), 'GitHub metadata', config)
    name = surface['repository']['full_name']
    resources = surface['resources']
    runs = [item for page in resources.get('actions/runs', []) for item in page['workflow_runs']]
    artifacts = [item for page in resources.get('actions/artifacts', []) for item in page['artifacts'] if not item['expired']]
    if runs or artifacts:
        def fetch_archive(endpoint, label):
            data = run(['gh', 'api', endpoint], repo).stdout
            text = archive_text(data)
            return (scanner(repo, 'history', data=text, label=label) +
                    privacy(text.decode(errors='replace'), label, config))

        with ThreadPoolExecutor(max_workers=6) as pool:
            futures = (
                [pool.submit(fetch_archive, f'repos/{name}/actions/runs/{item["id"]}/logs', f'Actions run {item["id"]}')
                 for item in runs] +
                [pool.submit(fetch_archive, f'repos/{name}/actions/artifacts/{item["id"]}/zip', f'Actions artifact {item["id"]}')
                 for item in artifacts]
            )
            for future in futures:
                output += future.result()
    # Media and packaged releases need content inspection, not a text-only pass.
    binary_paths, seen_media = [], set()
    raw = git(repo, 'log', '--all', '--full-history', '-m', '--diff-filter=AM',
              '--raw', '--no-abbrev', '--format=guard-commit:%H', '-z')
    tokens = iter(raw.split(b'\0'))
    commit = ''
    for token in tokens:
        token = token.lstrip(b'\n')
        if not token:
            continue
        if token.startswith(b'guard-commit:'):
            commit = token[13:].decode()
            continue
        if token.startswith(b':'):
            fields = token.decode(errors='replace').split()
            path = os.fsdecode(next(tokens, b''))
            if len(fields) >= 4 and MEDIA_RE.search(path):
                oid = fields[3]
                if (oid, path) not in seen_media:
                    seen_media.add((oid, path))
                    binary_paths.append({'object': oid, 'path': path, 'commit': commit})
    if binary_paths:
        approved_binaries = load(state_dir(repo) / 'binary-reviews.json', {})
        oids = list(dict.fromkeys(item['object'] for item in binary_paths))
        request = ('\n'.join(oids) + '\n').encode()
        stream = io.BytesIO(run(['git', 'cat-file', '--batch'], repo, data=request).stdout)
        digests = {}
        for oid in oids:
            header = stream.readline().split()
            if len(header) != 3 or header[1] != b'blob':
                raise GuardError('Git did not return the media object.')
            size = int(header[2])
            content = stream.read(size)
            if len(content) != size or stream.read(1) != b'\n':
                raise GuardError('Git did not return the complete media object.')
            digests[oid] = hashlib.sha256(content).hexdigest()
        for item in binary_paths:
            if digests[item['object']] not in approved_binaries:
                output.append(finding('media-review', item['path'], 0, item['commit']))
    for page in resources.get('releases', []):
        for release in page:
            for asset in release.get('assets', []):
                output.append(finding('release-asset-review', f'GitHub asset {asset["id"]}'))
    if surface['repository'].get('private') is False and scanning_off(surface['repository']):
        output.append(finding('secret-scanning-off', 'GitHub settings'))
    files = set(git(repo, 'ls-tree', '-r', '--name-only', 'HEAD').decode().splitlines())
    if not any(Path(item).name.lower().startswith('readme') for item in files if '/' not in item):
        output.append(finding('missing-readme', 'README.md'))
    if not any(re.fullmatch(r'(?:LICEN[CS]E|COPYING)(?:\..*)?', item, re.I) for item in files):
        output.append(finding('missing-license', 'LICENSE'))
    for readme in sorted(item for item in files if '/' not in item and item.lower().startswith('readme')):
        text = git(repo, 'show', f'HEAD:{readme}').decode(errors='replace')
        for number, line in enumerate(text.splitlines(), 1):
            if re.match(r'#{1,6}\s+(?:testing|tests|validation|release checklist)\s*$', line, re.I):
                output.append(finding('readme-checklist', readme, number))
    result = {'snapshot': snapshot(repo, surface), 'head': git(repo, 'rev-parse', 'HEAD').decode().strip(),
              'github': {'full_name': name, 'private': surface['repository']['private'],
                         'description': surface['repository'].get('description'),
                         'homepage': surface['repository'].get('homepage'),
                         'topics': surface['repository'].get('topics'),
                         'actions_enabled': surface.get('actions_permissions', {}).get('enabled')},
              'scope': 'local' if local_only else 'full',
              'findings': output, 'media_to_review': binary_paths,
              'configuration': configuration(repo),
              'manual_surfaces': MANUAL_SURFACES,
              'review_guide': str(SKILL / 'references/release-review.md'),
              'policy_hash': policy_hash()}
    save(state_dir(repo) / 'github-surface.json', surface)
    result['report_path'] = write_report(repo, result)
    save(state_dir(repo) / 'audit.json', result)
    return result


def review(repo, decision, report_path):
    state = state_dir(repo)
    audit = load(state / 'audit.json')
    if not audit:
        raise GuardError('Run prepare-public before recording a review.')
    require_clean(repo)
    surface = load(state / 'github-surface.json')
    if snapshot(repo, surface) != audit['snapshot']:
        raise GuardError('The audited revision or policy changed. Run prepare-public again.')
    report = Path(report_path).read_text()
    report_html.review_body(report)
    if decision == 'ready' and audit['findings']:
        raise GuardError('Resolve all automated findings before marking the review ready.')
    destination = state / 'review.html'
    destination.write_text(report)
    destination.chmod(0o600)
    record = {'snapshot': audit['snapshot'], 'decision': decision,
              'scope': audit.get('scope', 'full'),
              'report_sha256': hashlib.sha256(report.encode()).hexdigest(),
              'next_step': 'Wait for the user\'s first-release decision.'}
    save(state / 'review.json', record)
    (state / 'review.md').unlink(missing_ok=True)
    record['report_path'] = write_report(repo, audit)
    return record


def approve_finding(repo, fingerprint, note):
    state = state_dir(repo)
    audit = load(state / 'audit.json', {})
    author = next((item for item in audit.get('findings', [])
                   if item.get('fingerprint') == fingerprint and
                   item.get('rule') == 'private-name' and item.get('path') == 'Git author name'), None)
    if author:
        _, identities = author_findings(repo, ['--all', '--full-history', '-m'], scoped_policy(repo))
        if fingerprint not in identities or not note.strip():
            raise GuardError('Select a current author-name finding from the audit and give the review reason.')
        records = load(state / 'author-approvals.json', {})
        records[fingerprint] = {'identity': identities[fingerprint], 'note': note}
        save(state / 'author-approvals.json', records)
        print('Recorded approval for this exact Git author name and email. Run the audit again.')
        return
    findings = check(repo, 'staged') + audit.get('findings', [])
    item = next((item for item in findings if item.get('fingerprint') == fingerprint), None)
    if not item or not note.strip():
        raise GuardError('Select a scanner fingerprint from check --json or the current audit and give the review reason.')
    records = load(state / 'scanner-exceptions.json', {})
    records[fingerprint] = {'rule': item['rule'], 'path': item['path'], 'note': note}
    save(state / 'scanner-exceptions.json', records)
    print('Recorded an exception for that exact value, rule and source. Run the audit again.')


def publish(repo, confirm):
    if not confirm:
        raise GuardError('Use --confirm OWNER/REPO only when the user requests this public release.')
    state = state_dir(repo)
    recorded = load(state / 'review.json', {})
    if recorded.get('decision') != 'ready':
        raise GuardError('A ready code review is required before public release.')
    if recorded.get('scope') == 'local':
        raise GuardError('A full GitHub audit and ready review are required before public release.')
    require_clean(repo)
    current = prepare(repo)
    if current['github']['full_name'].lower() != confirm.lower():
        raise GuardError('The confirmation does not match origin.')
    if current['findings'] or current['snapshot'] != recorded.get('snapshot'):
        raise GuardError('The audit changed. Resolve findings and record a new code review.')
    report = state / 'review.html'
    if not report.is_file() or hashlib.sha256(report.read_bytes()).hexdigest() != recorded.get('report_sha256'):
        raise GuardError('The recorded code review changed or is missing.')
    branch = gh_json(repo, 'repos/' + confirm)['default_branch']
    local = git(repo, 'rev-parse', 'HEAD').strip()
    remote = git(repo, 'rev-parse', 'refs/remotes/origin/' + branch).strip()
    if local != remote:
        raise GuardError('The reviewed HEAD must match the pushed default branch.')
    run(['gh', 'api', '--method', 'PATCH', f'repos/{confirm}', '-f', 'visibility=public'], repo)
    actual = gh_json(repo, 'repos/' + confirm)
    if actual['private']:
        raise GuardError('GitHub did not confirm public visibility.')
    # Secret scanning is available after the change to public. A public
    # repository without it must not remain public.
    try:
        run(['gh', 'api', '--method', 'PATCH', f'repos/{confirm}', '--input', '-'], repo,
            data=json.dumps({'security_and_analysis': SCANNING}).encode())
        missing = scanning_off(gh_json(repo, 'repos/' + confirm))
    except GuardError:
        missing = list(SCANNING)
    if missing:
        run(['gh', 'api', '--method', 'PATCH', f'repos/{confirm}', '-f', 'visibility=private'], repo)
        raise GuardError(f'GitHub did not confirm {", ".join(missing)}. The repository is private again.')
    enable(repo, 'candidate')
    print(f'Public: https://github.com/{confirm} (secret scanning and push protection on)')


def check_text(data, label, profile, config):
    findings = scanner(None, 'staged', data=data, label=label)
    if profile == 'candidate':
        findings += privacy(data.decode(errors='replace'), label, config)
    return findings


def check_texts(contents, profile, config):
    """Batch multiple text items into one Betterleaks stdin call."""
    if not contents:
        return []
    if len(contents) == 1:
        label, data = contents[0]
        return check_text(data, label, profile, config)
    chunks, ranges, cursor = [], [], 1
    for label, data in contents:
        piece = data if data.endswith(b'\n') else data + b'\n'
        count = piece.count(b'\n')
        chunks.append(piece)
        ranges.append((cursor, cursor + count - 1, label))
        cursor += count
    findings = scanner(None, 'staged', data=b''.join(chunks), label='metadata')
    for item in findings:
        line = item['line']
        for start, end, label in ranges:
            if start <= line <= end:
                item['path'] = label
                item['line'] = line - start + 1
                break
    if profile == 'candidate':
        for label, data in contents:
            findings += privacy(data.decode(errors='replace'), label, config)
    return findings


# Flags whose values gh posts as text, or reads from a file and posts.
GH_POSTS = {
    'pr create': {'-t': 'text', '--title': 'text', '-b': 'text', '--body': 'text', '-F': 'file', '--body-file': 'file'},
    'pr comment': {'-b': 'text', '--body': 'text', '-F': 'file', '--body-file': 'file'},
    'pr review': {'-b': 'text', '--body': 'text', '-F': 'file', '--body-file': 'file'},
    'release create': {'-t': 'text', '--title': 'text', '-n': 'text', '--notes': 'text',
                       '-F': 'file', '--notes-file': 'file'},
    'pr merge': {'-t': 'text', '--subject': 'text', '-b': 'text', '--body': 'text', '-F': 'file', '--body-file': 'file'},
    'repo create': {'-d': 'text', '--description': 'text', '-h': 'text', '--homepage': 'text'},
    'repo edit': {'-d': 'text', '--description': 'text', '-h': 'text', '--homepage': 'text', '--add-topic': 'text'},
    'gist create': {'-d': 'text', '--desc': 'text', '-f': 'value', '--filename': 'value'},
    'gist edit': {'-d': 'text', '--desc': 'text', '-a': 'file', '--add': 'file', '-f': 'value', '--filename': 'value'},
}
GH_POSTS['pr edit'] = GH_POSTS['issue create'] = GH_POSTS['issue edit'] = GH_POSTS['pr create']
GH_POSTS['issue comment'] = GH_POSTS['pr comment']
GH_POSTS['release edit'] = GH_POSTS['release create']


def gh_posts(argv):
    """Return the target, texts and files of a gh command that posts text."""
    if len(argv) < 2:
        return None
    command = f'{argv[0]} {"create" if argv[1] == "new" else argv[1]}'
    flags = GH_POSTS.get(command)
    if flags is None:
        return None
    flags = {**flags, '-R': 'repo', '--repo': 'repo'}
    target, texts, files, positional = os.environ.get('GH_REPO'), [], [], []
    rest = argv[2:]
    index = 0
    while index < len(rest):
        item, value = rest[index], None
        name = item
        if item.startswith('--') and '=' in item:
            name, value = item.split('=', 1)
        elif not item.startswith('--') and item[:2] in flags and len(item) > 2:
            name, value = item[:2], item[2:].removeprefix('=')
        if name in flags and value is None:
            index += 1
            value = rest[index] if index < len(rest) else ''
        kind = flags.get(name)
        if kind == 'repo':
            target = value
        elif kind == 'text':
            texts.append((name, value.encode()))
        elif kind == 'file':
            files.append(value)
        elif command == 'gist create' and not item.startswith('-'):
            files.append(item)
            positional.append(index + 2)
        elif command in ('repo create', 'repo edit', 'gist edit') and not item.startswith('-') and target is None:
            target = item
        index += 1
    # A new repository or gist has no visibility to read yet; its flags set it.
    visibility = None
    if command == 'repo create':
        visibility = 'private' if {'--private', '--internal'} & set(rest) else 'public'
    elif command == 'gist create':
        visibility = 'public' if {'-p', '--public'} & set(rest) else 'private'
    return {'gist': argv[0] == 'gist', 'target': target, 'texts': texts, 'files': files, 'visibility': visibility,
            'positional': positional if command == 'gist create' else []}


def is_binary(data):
    """Return True for content that the gist API refuses as binary."""
    if b'\0' in data[:8192]:
        return True
    try:
        data.decode()
    except UnicodeDecodeError:
        return True
    return False


def gist_with_binaries(gh, argv, positional, binaries, stdin, env):
    """Create a gist from the text files, then push the binary files to its Git URL.

    The gist API takes only text. A gist is also a Git repository, and Git takes any file.
    """
    names = [Path(argv[index]).name for index in binaries]
    texts = [argv[index] for index in positional if index not in binaries]
    if len(set(names)) != len(names) or set(names) & {Path(item).name for item in texts}:
        raise GuardError('Two gist files have the same name.')
    command = [item for index, item in enumerate(argv) if index not in binaries]
    workspace = Path(tempfile.mkdtemp(prefix='repo-guard-gist-'))
    try:
        if not texts:
            # The API needs one text file to create the gist.
            readme = workspace / 'README.md'
            readme.write_text(' '.join(names) + '\n')
            command.append(str(readme))
        created = subprocess.run([gh, *command], input=stdin, env=env, stdout=subprocess.PIPE)
        if created.returncode:
            return created.returncode
        url = (created.stdout.decode().split() or [''])[-1]
        gist = url.rstrip('/').rsplit('/', 1)[-1]
        if not re.fullmatch(r'[0-9a-f]{20,}', gist):
            raise GuardError('gh printed no gist URL.')
        checkout = workspace / 'gist'
        # gh gives Git its own authentication.
        helper = ['-c', 'credential.helper=', '-c', f'credential.helper=!{shlex.quote(gh)} auth git-credential']
        git_env = dict(env, GIT_TERMINAL_PROMPT='0')
        try:
            run(['git', *helper, 'clone', '-q', f'https://gist.github.com/{gist}.git', checkout], env=git_env)
            for index, name in zip(binaries, names):
                shutil.copyfile(argv[index], checkout / name)
            identity = []
            if not run(['git', 'config', 'user.email'], checkout, allowed=(0, 1)).stdout.strip():
                identity = ['-c', 'user.name=gist', '-c', 'user.email=gist@users.noreply.github.com']
            run(['git', 'add', '--', *names], checkout)
            run(['git', *identity, 'commit', '-q', '-m', 'Add binary files'], checkout)
            run(['git', *helper, 'push', '-q', 'origin', 'HEAD'], checkout, env=git_env)
        except (GuardError, OSError):
            print(f'repo-guard: {url} has the text files, but not the binary files.', file=sys.stderr)
            raise
        sys.stdout.write(created.stdout.decode())
        return 0
    finally:
        shutil.rmtree(workspace, ignore_errors=True)


def linked_gists(contents, gh):
    """Read each gist that the text links, so it gets the check of the text."""
    output = []
    pattern = rb'gist\.github(?:usercontent)?\.com/[\w-]+/([0-9a-f]{20,})'
    for gist in dict.fromkeys(match.decode() for _, data in contents for match in re.findall(pattern, data)):
        output.append((f'gist {gist}', run([gh, 'gist', 'view', gist, '--raw', '--allow-escape-sequences']).stdout))
    return output


def real_gh():
    if os.environ.get('REPO_GUARD_GH'):
        return os.environ['REPO_GUARD_GH']
    guards = {SHIM.resolve(), (Path.home() / 'Work/agent_config/shims/gh').resolve()}
    for folder in os.environ.get('PATH', '').split(os.pathsep):
        item = Path(folder) / 'gh'
        if item.is_file() and os.access(item, os.X_OK) and item.resolve() not in guards:
            return str(item)
    raise GuardError('No gh command was found after the repo-guard wrapper.')


def post_profile(target, gh):
    """Use the full check unless the target is a known private repository."""
    try:
        root = repo_root(Path.cwd())
        local = github_name(root)
        target = target or local
        if local.lower() == target.lower() and public_profile(root):
            return 'candidate', target
    except GuardError:
        pass
    if not target:
        return 'candidate', None
    result = subprocess.run([gh, 'api', f'repos/{target}', '--jq', '.private'], capture_output=True)
    return ('private' if result.returncode == 0 and result.stdout.strip() == b'true' else 'candidate'), target


def makes_public(argv):
    """Return True when gh would create a public repository or change one to public."""
    if '--help' in argv:
        return False
    if argv[:2] in (['repo', 'create'], ['repo', 'new']):
        return not {'--private', '--internal'} & set(argv)
    return argv[:2] == ['repo', 'edit'] and ('--visibility=public' in argv or any(
        flag == '--visibility' and value == 'public' for flag, value in zip(argv, argv[1:])))


def gh_wrapper(argv):
    """Check the text that gh posts to GitHub, then run the real gh."""
    # Only publish audits a repository and turns on GitHub secret scanning.
    if makes_public(argv):
        print('repo-guard: gh did not make the repository public. Create it with --private, '
              'then run repo-guard publish.', file=sys.stderr)
        return 1
    try:
        gh = real_gh()
        post = gh_posts(argv)
        env = dict(os.environ)
        if post is None:
            os.execve(gh, [gh, *argv], env)
        stdin = None
        contents = list(post['texts'])
        for name in post['files']:
            if name == '-':
                stdin = sys.stdin.buffer.read()
                contents.append(('stdin', stdin))
            elif Path(name).is_file():
                contents.append((name, Path(name).read_bytes()))
        # A secret gist is readable by anyone with its link.
        if post['gist']:
            # A secret gist reaches only the people who get its link. The text
            # that links it gets the check of the place where the link appears.
            visibility = post['visibility']
            if visibility is None and post['target']:
                visibility = 'public' if run([gh, 'api', f'gists/{post["target"]}', '--jq', '.public']).stdout.strip() == b'true' else 'private'
            profile, target = ('candidate' if visibility == 'public' else 'private'), None
        elif post['visibility']:
            profile, target = ('private' if post['visibility'] == 'private' else 'candidate'), post['target']
        else:
            profile, target = post_profile(post['target'], gh)
        config = scoped_policy(target=target)
        if not post['gist']:
            contents += linked_gists(contents, gh)
        findings = check_texts(contents, profile, config)
    except (GuardError, OSError, ValueError) as error:
        print(f'repo-guard: {error} gh did not post the text.', file=sys.stderr)
        return 2
    if findings:
        emit(findings)
        print('repo-guard: gh did not post the text. Remove the findings and run the command again.', file=sys.stderr)
        return 1
    binaries = [index for index in post['positional'] if index < len(argv) and argv[index] != '-'
                and Path(argv[index]).is_file() and is_binary(Path(argv[index]).read_bytes())]
    if binaries:
        try:
            return gist_with_binaries(gh, argv, post['positional'], binaries, stdin, env)
        except (GuardError, OSError) as error:
            print(f'repo-guard: {error}', file=sys.stderr)
            return 2
    if stdin is None:
        os.execve(gh, [gh, *argv], env)
    return subprocess.run([gh, *argv], input=stdin, env=env).returncode


FIXES = {
    'personal-path': 'personal-path: use /home/example/, $HOME or <home> in public text.',
    'worktree-path': 'worktree-path: use example-*, sample-*, demo-* or <checkout> names. '
                     'Keep local paths in settings outside Git.',
    'private-name': 'private-name: remove the name. For a public product name of this repository, add it '
                    'to [public_terms] in the policy. For a reviewed public Git author, use approve-finding.',
    'binary-review': 'binary-review: inspect the file, then run repo-guard approve-binary FILE --note REASON.',
    'large-file': 'large-file: remove the large file or inspect it, then run repo-guard approve-binary FILE --note REASON.',
    'media-review': 'media-review: inspect each image or archive. For a current file, run repo-guard approve-binary FILE --note REASON. For deleted historical media, use repo-guard clean-history.',
    'readme-checklist': 'readme-checklist: remove the Testing, Validation or release checklist section from the '
                        'README; keep proof in the private review. For an approved section, use approve-finding.',
    'credential': 'Credential: remove it. For a fake test value, run repo-guard check --json, then '
                  'repo-guard approve-finding --fingerprint HASH --note REASON.',
}
NO_APPROVAL = {'private-domain', 'private-email', 'private-repo-url', 'sensitive-filename',
               'sensitive-filename-history', 'release-asset-review', 'secret-scanning-off',
               'missing-readme', 'missing-license'}


def emit(findings, more='Use prepare-public for the full local audit.'):
    for item in findings[:100]:
        print(f'{item["rule"]}: {item["path"]}:{item["line"]}')
    if len(findings) > 100:
        print(f'{len(findings) - 100} more findings. {more}')
    if not findings:
        print('No findings from active credential and repository policy checks. '
              'Review project-specific content before sharing.')
    rules = {item['rule'] for item in findings}
    for rule, fix in FIXES.items():
        if rule in rules:
            print(fix)
    if rules - set(FIXES) - NO_APPROVAL:
        print(FIXES['credential'])
    return bool(findings)


def file_history(repo, revision, upstream, paths):
    """Report recorded Git history, without assigning authorship or license terms."""
    def read(*args, allowed=(0,)):
        return run(['git', '--no-replace-objects', '--literal-pathspecs', *args], repo,
                   allowed=allowed, env=dict(os.environ, GIT_NO_LAZY_FETCH='1',
                                             GIT_OPTIONAL_LOCKS='0')).stdout

    result = {'revision': None, 'upstream_revision': None, 'files': [],
              'limits': 'Git additions and blob matches do not prove authorship, independent invention, '
                        'license obligations, or runtime dependencies. Review copied or modified content separately.'}
    try:
        result['revision'] = read('rev-parse', '--verify', '--end-of-options', revision + '^{commit}').decode().strip()
        result['upstream_revision'] = read('rev-parse', '--verify', '--end-of-options', upstream + '^{commit}').decode().strip()
        source, upstream_commit = result['revision'], result['upstream_revision']
        grafts = Path(read('rev-parse', '--git-path', 'info/grafts').decode().strip())
        if not grafts.is_absolute():
            grafts = repo / grafts
        incomplete = (read('rev-parse', '--is-shallow-repository').strip() == b'true'
                      or bool(read('replace', '--list').strip()) or grafts.exists()
                      or not read('merge-base', source, upstream_commit, allowed=(0, 1)).strip())
        upstream_objects = set(read('rev-list', '--objects', '--no-object-names', upstream_commit).splitlines())
    except GuardError:
        incomplete = True
        upstream_objects = set()
    for path in paths:
        if not path or Path(path).is_absolute() or '..' in Path(path).parts:
            raise GuardError('Use repository-relative file paths without parent traversal.')
        item = {'path': path, 'history_status': 'unknown', 'trail': [], 'first_addition': None,
                'first_addition_in_upstream_history': None, 'first_blob_in_upstream_history': None}
        result['files'].append(item)
        if incomplete:
            item['reason'] = 'Missing refs, shallow, replaced, grafted, or unrelated history.'
            continue
        try:
            read('cat-file', '-e', source + ':' + path)
            tokens = iter(read('log', '--follow', '--format=commit:%H', '--name-status', '-z',
                               source, '--', path).split(b'\0'))
            commit = None
            for token in tokens:
                token = token.lstrip(b'\n')
                if not token:
                    continue
                if token.startswith(b'commit:'):
                    commit = token[7:].decode()
                    continue
                status = token.decode()
                old_path = os.fsdecode(next(tokens))
                new_path = os.fsdecode(next(tokens)) if status.startswith(('R', 'C')) else old_path
                item['trail'].append({'commit': commit, 'status': status,
                                      'path': new_path, 'previous_path': old_path})
            additions = [entry for entry in item['trail'] if entry['status'] == 'A']
            if len(additions) != 1:
                item['reason'] = 'No single recorded first addition. Review the history manually.'
                continue
            addition = additions[0]
            item['first_addition'] = {'commit': addition['commit'], 'path': addition['path']}
            if len(read('rev-list', '--parents', '-n', '1', addition['commit']).split()) < 2:
                item['reason'] = 'The first recorded addition is a root commit; earlier origin is unknown.'
                continue
            blob = read('rev-parse', '--verify', addition['commit'] + ':' + addition['path']).strip()
            item['first_addition_in_upstream_history'] = run(
                ['git', '--no-replace-objects', 'merge-base', '--is-ancestor', addition['commit'], upstream_commit],
                repo, allowed=(0, 1), env=dict(os.environ, GIT_NO_LAZY_FETCH='1')).returncode == 0
            item['first_blob_in_upstream_history'] = blob in upstream_objects
            item['history_status'] = 'recorded'
        except (GuardError, StopIteration):
            item['reason'] = 'The file or required history objects are unavailable.'
    return result


def init_repo(repo, target):
    """Configure a new checkout for public-ready development: noreply author, target, and candidate hooks."""
    if not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+', target):
        raise GuardError('Use an exact OWNER/REPO as the planned target.')
    owner = target.split('/', 1)[0]
    noreply = f'{owner}@users.noreply.github.com'
    git(repo, 'config', '--local', 'user.name', owner)
    git(repo, 'config', '--local', 'user.email', noreply)
    git(repo, 'config', '--local', 'repoGuard.publicRepository', target)
    enabled = enable(repo, 'candidate')
    return {
        'repo': str(repo),
        'target': target,
        'author': f'{owner} <{noreply}>',
        'profile': enabled['profile'],
        'hooks': enabled['hooks'],
    }


DESCRIPTIONS = {
    'init': 'Configure a new checkout with a GitHub noreply author, planned OWNER/REPO target, '
            'and candidate hooks so commits start public-ready.',
    'clean-history': 'Copy the current tracked files and the local Git excludes of a clean, private GitHub '
                     'repository into a new repository with one commit by your GitHub noreply address. The '
                     'source does not change. Then run prepare-public --local-only --target OWNER/NEW_REPO '
                     'on the copy, and the full audit after you push it.',
    'prepare-public': 'Audit all refs, pull request heads, commit metadata and GitHub content. Write a '
                      'private HTML report. Change nothing on GitHub.',
}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='action', required=True)
    commands.add_parser('install').add_argument(
        '--skills-dir', action='append', type=Path,
        help='Agent skill folder for the public-repo skill (repeat for more). '
             'Default: ~/.claude/skills and ~/.codex/skills when they exist')
    text = commands.add_parser('check-text')
    text.add_argument('files', nargs='*', default=['-'], help='Text files to check; - reads standard input')
    text.add_argument('--profile', choices=('candidate', 'private'), default='candidate')
    text.add_argument('--target', help='OWNER/REPO whose own links are allowed')
    text.add_argument('--linked-gists', action='store_true', help='Also read and check each gist that the text links')
    preview = commands.add_parser('readme-preview', description='Render each README as GitHub does, in light and '
                                  'dark mode, with the live GitHub version for comparison, into one local HTML page.')
    preview.add_argument('--repo', type=Path, action='append', required=True, help='Checkout to show (repeat for more)')
    preview.add_argument('--output', type=Path, required=True, help='HTML file to write; keep it outside Git')
    history = commands.add_parser('file-history', help='Print private Git evidence before an extraction loses its history')
    history.add_argument('--repo', type=Path, default=Path.cwd())
    history.add_argument('--revision', default='HEAD')
    history.add_argument('--upstream', required=True, help='Local upstream ref to compare; does not fetch')
    history.add_argument('paths', nargs='+', help='Source paths; save output outside the candidate repository')
    for name in ('init', 'enable', 'check', 'hook', 'prepare-public', 'review', 'publish', 'status', 'approve-binary', 'approve-finding', 'clean-history'):
        sub = commands.add_parser(name, description=DESCRIPTIONS.get(name))
        sub.add_argument('--repo', type=Path, default=Path.cwd())
        if name == 'init':
            sub.add_argument('--target', required=True, help='Planned OWNER/REPO (sets noreply author and candidate hooks)')
        if name == 'enable':
            sub.add_argument('--profile', choices=('private', 'candidate'), default='candidate')
            sub.add_argument('--allow-private', action='store_true',
                             help='Lower a candidate checkout to the private profile')
            sub.add_argument('--global', dest='global_hooks', action='store_true',
                             help='Install Git 2.54 hooks globally (defaults to private profile unless a checkout sets candidate)')
        if name == 'check':
            sub.add_argument('--mode', choices=('staged', 'history'), default='staged')
            sub.add_argument('--json', action='store_true', help='Print redacted findings and their exact fingerprints')
        if name == 'hook':
            sub.add_argument('event', choices=tuple(EVENTS))
            sub.add_argument('arguments', nargs='*')
        if name == 'review':
            sub.add_argument('--decision', choices=('ready', 'blocked'), required=True)
            sub.add_argument('--report', type=Path, required=True)
        if name == 'publish':
            sub.add_argument('--confirm')
        if name == 'prepare-public':
            sub.add_argument('--local-only', action='store_true',
                             help='Audit local history only; a full GitHub audit is still required for publication')
            sub.add_argument('--target', help='Planned OWNER/REPO for a local-only audit before creation')
            sub.add_argument('--json', action='store_true',
                             help='Print compact JSON summary including findings and report paths')
        if name == 'clean-history':
            sub.add_argument('--destination', type=Path, required=True,
                             help='New repository path, for example CHECKOUT/.worktrees/public-source')
            sub.add_argument('--confirm', required=True, help='OWNER/REPO of the clean, private source repository')
        if name == 'approve-binary':
            sub.add_argument('files', type=Path, nargs='+', metavar='FILE')
            sub.add_argument('--note', required=True)
        if name == 'approve-finding':
            sub.add_argument('--fingerprint', required=True)
            sub.add_argument('--note', required=True)
    args = parser.parse_args(argv)
    try:
        if args.action == 'install':
            install(args.skills_dir)
            return 0
        if args.action == 'check-text':
            config = scoped_policy(target=args.target)
            contents = [('stdin', sys.stdin.buffer.read()) if name == '-' else (name, Path(name).read_bytes())
                        for name in args.files]
            if args.linked_gists:
                contents += linked_gists(contents, real_gh())
            findings = check_texts(contents, args.profile, config)
            return int(emit(findings))
        if args.action == 'readme-preview':
            print(json.dumps(readme_preview.preview(args.repo, args.output, real_gh()), indent=2))
            return 0
        if args.action == 'enable' and args.global_hooks:
            print(json.dumps(enable_global(), indent=2))
            return 0
        repo = repo_root(args.repo)
        if args.action == 'file-history':
            result = file_history(repo, args.revision, args.upstream, args.paths)
            print(json.dumps(result, indent=2))
            return int(any(item['history_status'] == 'unknown' for item in result['files']))
        elif args.action == 'init':
            print(json.dumps(init_repo(repo, args.target), indent=2))
        elif args.action == 'enable':
            print(json.dumps(enable(repo, args.profile, args.allow_private), indent=2))
        elif args.action == 'check':
            findings = check(repo, args.mode)
            if args.json:
                print(json.dumps(findings, indent=2))
                return int(bool(findings))
            return int(emit(findings))
        elif args.action == 'hook':
            data = sys.stdin.buffer.read() if args.event == 'pre-push' else b''
            return int(emit(hook(repo, args.event, args.arguments, data)))
        elif args.action == 'prepare-public':
            result = prepare(repo, local_only=args.local_only, target=args.target)
            if args.json:
                print(json.dumps({
                    'findings': result['findings'],
                    'audit_path': str(state_dir(repo) / 'audit.json'),
                    'report_path': result['report_path'],
                    'snapshot': result['snapshot'],
                    'profile': 'candidate' if public_profile(repo) else 'private',
                }, indent=2))
                return int(bool(result['findings']))
            emit(result['findings'], f'See {result["report_path"]} for all findings.')
            print(f'Code and content review required. Audit: {state_dir(repo) / "audit.json"}')
            print(f'HTML report: {result["report_path"]}')
            print('Preparation stops at local review. Wait for the user\'s release decision.')
            return int(bool(result['findings']))
        elif args.action == 'review':
            print(json.dumps(review(repo, args.decision, args.report), indent=2))
        elif args.action == 'publish':
            publish(repo, args.confirm)
        elif args.action == 'clean-history':
            print(json.dumps(clean_history(repo, args.destination, args.confirm), indent=2))
        elif args.action == 'status':
            value = {'profile': 'candidate' if public_profile(repo) else 'private',
                     'public_repository': scoped_policy(repo).get('public_repository'),
                     'audit': load(state_dir(repo) / 'audit.json'),
                     'review': load(state_dir(repo) / 'review.json'),
                     'hooks': {event: git(repo, 'hook', 'list', event, allowed=(0, 1)).decode().strip() for event in EVENTS}}
            print(json.dumps(value, indent=2))
        elif args.action == 'approve-binary':
            state = state_dir(repo) / 'binary-reviews.json'
            records = load(state, {})
            for item in args.files:
                file = item.resolve().relative_to(repo.resolve()) if item.is_absolute() else item
                blob = git(repo, 'show', ':' + file.as_posix())
                records[hashlib.sha256(blob).hexdigest()] = {'path': file.as_posix(), 'note': args.note}
            save(state, records)
            print(f'Recorded content review for {len(args.files)} exact staged file(s).')
        elif args.action == 'approve-finding':
            approve_finding(repo, args.fingerprint, args.note)
        return 0
    except (GuardError, OSError, ValueError, KeyError) as error:
        print(f'repo-guard: {error}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
