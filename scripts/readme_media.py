# /// script
# requires-python = ">=3.11"
# dependencies = ["playwright"]
# ///
"""Make docs/readme/* from real repo-guard runs on a sample repository.

Usage: uv run scripts/readme_media.py
Needs Git 2.54+, a local Chromium (CHROMIUM, default /usr/bin/chromium) and
ffmpeg with libwebp. The sample uses a temporary HOME, the example policy and
fake test tokens, so no real policy or path gets into the images.
"""
import html
import os
from pathlib import Path
import random
import shutil
import string
import subprocess
import sys

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'docs/readme'
SANDBOX = Path('/tmp/rg')
HOME = SANDBOX / 'home'
APP = SANDBOX / 'sync'
CHROMIUM = os.environ.get('CHROMIUM', '/usr/bin/chromium')
SCANNER = Path(os.environ.get('REPO_GUARD_BINARY') or Path.home() / '.local/share/repo-guard/betterleaks-1.9.0')


def fake_token(seed):
    """A fake GitHub token, made at run time so no token is in this file."""
    rng = random.Random(seed)
    return 'ghp' + '_' + ''.join(rng.choice(string.ascii_letters + string.digits) for _ in range(36))


def environment():
    env = {key: value for key, value in os.environ.items()
           if not key.startswith(('XDG_', 'REPO_GUARD_', 'GIT_', 'GH_'))}
    stub = SANDBOX / 'gh-stub'
    stub.write_text('#!/bin/sh\necho "gh stub: no request" >&2\nexit 3\n')
    stub.chmod(0o755)
    env.update(HOME=str(HOME), GIT_CONFIG_NOSYSTEM='1', PYTHONUNBUFFERED='1', LC_ALL='C.UTF-8',
               PATH=os.pathsep.join([str(ROOT / 'shims'), str(HOME / '.local/bin'), env['PATH']]),
               REPO_GUARD_STATE=str(SANDBOX / 'state'), REPO_GUARD_GH=str(stub),
               GIT_AUTHOR_DATE='2026-01-05T10:00:00Z', GIT_COMMITTER_DATE='2026-01-05T10:00:00Z')
    return env


def sh(command, env, cwd=APP):
    """Run one shell command. Return the command and its real output."""
    result = subprocess.run(['sh', '-c', command], cwd=cwd, env=env, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True)
    return command, result.stdout.rstrip('\n')


def quiet(command, env, cwd=APP):
    subprocess.run(['sh', '-c', command], cwd=cwd, env=env, check=True, capture_output=True)


def scenes():
    shutil.rmtree(SANDBOX, ignore_errors=True)
    (HOME / '.local/share/repo-guard').mkdir(parents=True)
    APP.mkdir()
    env = environment()
    if SCANNER.is_file():
        shutil.copy2(SCANNER, HOME / '.local/share/repo-guard' / SCANNER.name)
    # install copies the example policy and downloads the scanner when it is missing.
    quiet(f'{ROOT}/bin/repo-guard install', env, SANDBOX)
    quiet('git config --global user.name "Sample User" && git config --global user.email user@example.com'
          ' && git config --global init.defaultBranch main && git init -q', env)
    (APP / 'README.md').write_text('# Sync\n\nCopies files to a remote folder.\n')
    (APP / 'settings.py').write_text('import os\n\nTOKEN = os.environ["GITHUB_TOKEN"]\n')
    quiet('git add . && git commit -qm "Start sync" && repo-guard enable --profile candidate', env)

    # A change with a pasted token, a private name and a home path.
    (APP / 'settings.py').write_text(f'import os\n\nTOKEN = "{fake_token(7)}"\n')
    home_path = '/home/' + 'alex/sync/logs'
    (APP / 'README.md').write_text(f'# Sync\n\nCopies files to a remote folder.\nLogs go to {home_path}.\n'
                                   'Built for the Northwind team.\n')
    (APP / 'sync.py').write_text('from settings import TOKEN\n\n\ndef sync(path):\n    return path\n')
    quiet('git add .', env)
    blocked = sh('git commit -m "Add sync"', env)
    restore = sh('git restore --staged --worktree settings.py README.md', env)
    passed = sh('git commit -m "Add sync"', env)

    # A fake token in a test: approve that exact value.
    (APP / 'tests').mkdir()
    (APP / 'tests/test_auth.py').write_text(f'FAKE_TOKEN = "{fake_token(9)}"\n')
    quiet('git add tests', env)
    found = sh('repo-guard check --json', env)
    fingerprint = next(line.split('"')[3] for line in found[1].splitlines() if '"fingerprint"' in line)
    approve = sh(f"repo-guard approve-finding --fingerprint {fingerprint} --note 'Fake token in a test'", env)
    test_commit = sh('git commit -m "Add auth test"', env)

    # The gh wrapper checks pull request text before gh posts it.
    pr = sh('gh pr create --title "Add sync" --body "Tested on build.northwind.internal with Northwind data."', env)

    # The release audit of the full local history, before and after the fix.
    audit = sh('repo-guard prepare-public --local-only --target sample-owner/sync', env)
    (APP / 'LICENSE').write_text('MIT License\n')
    license_commit = sh('git add LICENSE && git commit -qm "Add license"', env)
    audit_again = sh('repo-guard prepare-public --local-only --target sample-owner/sync', env)

    return {
        'commit': [blocked],
        'approve': [found, approve, test_commit],
        'gh': [pr],
        'audit': [audit, license_commit, audit_again],
        'demo': [blocked, restore, passed],
    }


THEMES = {
    'dark': dict(bg='#0d1117', bar='#161b22', border='#30363d', text='#e6edf3', dim='#8b949e',
                 prompt='#3fb950', bad='#ff7b72', good='#3fb950', note='#d29922'),
    'light': dict(bg='#ffffff', bar='#f6f8fa', border='#d0d7de', text='#1f2328', dim='#656d76',
                  prompt='#1a7f37', bad='#cf222e', good='#1a7f37', note='#9a6700'),
}
MONO = '"JetBrains Mono", "JetBrainsMono Nerd Font", "DejaVu Sans Mono", ui-monospace, monospace'


def line_class(line):
    head = line.split(':', 1)[0]
    if line.startswith('No findings'):
        return 'good'
    if line.startswith('repo-guard:'):
        return 'note'
    if ' ' not in head and line.count(':') >= 2 and line.rsplit(':', 1)[-1].isdigit():
        return 'bad'
    if ' ' not in head and ': ' in line:
        return 'dim'
    return ''


def terminal_body(steps, typed=None):
    """steps: [(command, output)]. typed: the number of characters of the last command shown, or None for all."""
    parts = []
    for index, (command, output) in enumerate(steps):
        last = index == len(steps) - 1
        shown = command if typed is None or not last else command[:typed]
        parts.append(f'<div><span class="prompt">$</span> {html.escape(shown)}'
                     f'{"<span class=cursor></span>" if typed is not None and last else ""}</div>')
        if output and (typed is None or not last):
            parts += [f'<div class="{line_class(line)}">{html.escape(line) or "&nbsp;"}</div>'
                      for line in output.splitlines()]
    return ''.join(parts)


def page(theme, title, body, min_height=0, width=900):
    t = THEMES[theme]
    return f'''<!doctype html><html><head><meta charset="utf-8"><style>
html,body{{margin:0;background:transparent}}
.window{{width:{width}px;border:1px solid {t["border"]};border-radius:12px;overflow:hidden;background:{t["bg"]}}}
.bar{{height:36px;display:flex;align-items:center;gap:8px;padding:0 14px;background:{t["bar"]};
border-bottom:1px solid {t["border"]};font:500 13px system-ui,sans-serif;color:{t["dim"]}}}
.dot{{width:12px;height:12px;border-radius:50%}}.title{{flex:1;text-align:center;margin-right:52px}}
.term{{padding:16px 20px 20px;min-height:{min_height}px;box-sizing:border-box;font:14.5px/1.55 {MONO};color:{t["text"]};
white-space:pre-wrap;overflow-wrap:anywhere}}
.prompt{{color:{t["prompt"]};font-weight:700}}.bad{{color:{t["bad"]}}}.good{{color:{t["good"]}}}
.note{{color:{t["note"]}}}.dim{{color:{t["dim"]}}}
.cursor{{display:inline-block;width:8px;height:17px;vertical-align:-3px;background:{t["text"]};margin-left:1px}}
</style></head><body><div class="window"><div class="bar">
<span class="dot" style="background:#ff5f57"></span><span class="dot" style="background:#febc2e"></span>
<span class="dot" style="background:#28c840"></span><span class="title">{html.escape(title)}</span></div>
<div class="term">{body}</div></div></body></html>'''


def banner_page(window_html):
    return f'''<!doctype html><html><head><meta charset="utf-8"><style>
html,body{{margin:0;background:transparent}}
.banner{{width:1280px;height:560px;border-radius:24px;overflow:hidden;position:relative;
background:radial-gradient(900px 500px at 85% 20%,#1f3b2c 0%,transparent 60%),linear-gradient(135deg,#0b0f14,#111820);
font-family:Inter,system-ui,sans-serif;color:#e6edf3}}
.copy{{position:absolute;left:72px;top:50%;transform:translateY(-50%);width:430px}}
h1{{margin:0;font-size:64px;letter-spacing:-1.5px;font-weight:750}}
p{{margin:18px 0 0;font-size:25px;line-height:1.35;color:#b6c2cf}}
.tags{{margin-top:30px;font:500 16px {MONO};color:#3fb950}}
.shot{{position:absolute;left:575px;top:50%;transform-origin:left center;transform:translateY(-50%) scale(.72)}}
.shot .window{{box-shadow:0 24px 60px rgba(0,0,0,.55)}}
</style></head><body><div class="banner"><div class="copy"><h1>repo-guard</h1>
<p>Stop credentials and private names before they reach Git or GitHub.</p>
<div class="tags">git hooks · gh wrapper · release audit</div></div>
<div class="shot">{window_html}</div></div></body></html>'''


def window_only(document):
    style = document.split('<style>', 1)[1].split('</style>', 1)[0].replace('html,body{margin:0;background:transparent}', '')
    return '<style>' + style + '</style>' + document.split('<body>', 1)[1].rsplit('</body>', 1)[0]


SCREENS = {
    'commit': 'sync — git commit',
    'approve': 'sync — approve a fake value',
    'gh': 'sync — gh pr create',
    'audit': 'sync — prepare-public',
}


def main():
    data = scenes()
    OUT.mkdir(parents=True, exist_ok=True)
    frames = SANDBOX / 'frames'
    frames.mkdir()
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(executable_path=CHROMIUM, headless=True)
        tab = browser.new_page(viewport={'width': 1400, 'height': 900}, device_scale_factor=2)

        def shoot(document, path, selector='.window'):
            tab.set_content(document)
            tab.locator(selector).screenshot(path=str(path), omit_background=True)

        def height(document):
            tab.set_content(document)
            return tab.locator('.term').bounding_box()['height']

        # The two screens of a README table row share one height.
        for row in (('commit', 'gh'), ('approve', 'audit')):
            tallest = max(height(page('dark', SCREENS[name], terminal_body(data[name]))) for name in row)
            for name in row:
                for theme in THEMES:
                    shoot(page(theme, SCREENS[name], terminal_body(data[name]), tallest), OUT / f'{name}-{theme}.png')
        shoot(banner_page(window_only(page('dark', SCREENS['commit'], terminal_body(data['commit'])))),
              OUT / 'banner.png', '.banner')

        # Demo: type each command, then show its output. 20 frames per second.
        steps = data['demo']
        demo_height = height(page('dark', 'sync', terminal_body(steps)))
        tab.set_viewport_size({'width': 1000, 'height': 900})
        sequence = []
        for index in range(len(steps)):
            shown = steps[:index + 1]
            sequence += [(shown, typed, 1) for typed in range(len(steps[index][0]) + 1)]
            sequence += [(shown, len(steps[index][0]), 8), (shown, None, 50 if steps[index][1] else 6)]
        sequence[-1] = (sequence[-1][0], None, 70)
        number = 0
        for unique, (shown, typed, hold) in enumerate(sequence):
            still = frames / f'u{unique:04d}.png'
            shoot(page('dark', 'sync', terminal_body(shown, typed), demo_height), still)
            for _ in range(hold):
                os.link(still, frames / f'f{number:05d}.png')
                number += 1
        browser.close()
    subprocess.run(['ffmpeg', '-loglevel', 'error', '-y', '-framerate', '20', '-i', str(frames / 'f%05d.png'),
                    '-vf', 'scale=1200:-2:flags=lanczos', '-c:v', 'libwebp_anim', '-quality', '82', '-loop', '0',
                    str(OUT / 'demo.webp')], check=True)
    for item in sorted(OUT.iterdir()):
        print(f'{item.relative_to(ROOT)} {item.stat().st_size // 1024} KB')


if __name__ == '__main__':
    sys.exit(main())
