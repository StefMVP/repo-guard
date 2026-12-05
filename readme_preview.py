"""Render READMEs as GitHub does, in light and dark mode, into one local HTML page."""
import base64
from datetime import datetime
import hashlib
from html import escape, unescape
import json
import mimetypes
from pathlib import Path, PurePosixPath
import re
import subprocess

CSS = Path(__file__).resolve().parent / 'assets/github-markdown-css'
THEMES = ('light', 'dark')
PICTURE = re.compile(r'<picture\b[^>]*>(.*?)</picture>', re.S | re.I)
SOURCE = re.compile(r'<source\b[^>]*>', re.I)
IMG = re.compile(r'<img\b[^>]*>', re.I)
ATTR = re.compile(r'\b(src|srcset|href)="([^"]*)"', re.I)
EXTERNAL = re.compile(r'^(?:[a-z][a-z0-9+.-]*:|//|#)', re.I)


def git(repo, *args, check=True):
    result = subprocess.run(['git', '-C', str(repo), *args], capture_output=True)
    if check and result.returncode:
        raise ValueError(f'git {args[0]} failed in {repo}')
    return result


def github_name(repo):
    url = git(repo, 'remote', 'get-url', 'origin', check=False).stdout.decode().strip()
    match = re.search(r'github\.com[:/]([^/]+/[^/]+?)(?:\.git)?/?$', url)
    if not match:
        raise ValueError(f'{repo}: origin is not a GitHub repository')
    return match[1]


def default_ref(repo):
    result = git(repo, 'symbolic-ref', '--quiet', 'refs/remotes/origin/HEAD', check=False)
    if result.returncode == 0:
        return result.stdout.decode().strip().removeprefix('refs/')
    for name in ('remotes/origin/main', 'remotes/origin/master'):
        if git(repo, 'rev-parse', '--verify', '--quiet', name, check=False).returncode == 0:
            return name
    return None


class Source:
    """README files from the working tree (ref None) or from a commit."""

    def __init__(self, repo, ref=None):
        self.repo, self.ref = repo, ref

    def read(self, path):
        if self.ref is None:
            file = self.repo / path
            return file.read_bytes() if file.is_file() else None
        result = git(self.repo, 'show', f'{self.ref}:{path}', check=False)
        return result.stdout if result.returncode == 0 else None

    def readme(self):
        if self.ref is None:
            names = [item.name for item in self.repo.iterdir() if item.is_file()]
        else:
            names = git(self.repo, 'ls-tree', '--name-only', self.ref).stdout.decode().splitlines()
        for name in sorted(names, key=lambda item: (item.lower() != 'readme.md', item)):
            if name.lower().startswith('readme'):
                return name, self.read(name).decode(errors='replace')
        return None, None


def render_markdown(gh, text, context):
    body = json.dumps({'text': text, 'mode': 'gfm', 'context': context}).encode()
    result = subprocess.run([gh, 'api', '--method', 'POST', '/markdown', '--input', '-'],
                            input=body, capture_output=True)
    if result.returncode:
        raise ValueError(f'GitHub Markdown API failed for {context}: {result.stderr.decode().strip()}')
    return result.stdout.decode()


def theme_html(html, theme):
    """Do what GitHub does for one theme: pick <picture> sources and hide gh-*-mode-only images."""
    other = 'light' if theme == 'dark' else 'dark'

    def picture(match):
        inner = match[1]
        chosen = None
        for tag in SOURCE.findall(inner):
            media = re.search(r'media="([^"]*)"', tag)
            srcset = re.search(r'srcset="([^"]*)"', tag)
            if media and srcset and f'prefers-color-scheme: {theme}' in media[1].replace('  ', ' ') and chosen is None:
                chosen = srcset[1].split(',')[0].split()[0]
        inner = SOURCE.sub('', inner)
        if chosen:
            inner = IMG.sub(lambda img: re.sub(r'\bsrc="[^"]*"', f'src="{chosen}"', img[0], count=1), inner, count=1)
        return inner

    html = PICTURE.sub(picture, html)
    return IMG.sub(lambda img: '' if f'#gh-{other}-mode-only"' in img[0] else img[0], html)


def localize(html, source, readme, name, branch, images, sizes=None):
    """Inline repository images by content hash; point other relative links at GitHub."""
    base = PurePosixPath(readme).parent

    def resolve(value):
        path = PurePosixPath(*(base / unescape(value).split('#')[0].split('?')[0]).parts)
        parts = []
        for part in path.parts:
            if part == '..':
                parts and parts.pop()
            elif part != '.':
                parts.append(part)
        return '/'.join(parts)

    def attr(match):
        key, value = match[1], match[2]
        if not value or EXTERNAL.match(value):
            return match[0]
        if key.lower() == 'href':
            return f'{key}="https://github.com/{name}/blob/{branch}/{escape(resolve(value))}"'
        path = resolve(value.split()[0] if key.lower() == 'srcset' else value)
        data = source.read(path)
        if data is None:
            return f'{key}="missing:{escape(path)}" data-missing="{escape(path)}"'
        if sizes is not None:
            sizes[path] = len(data)
        digest = hashlib.sha256(data).hexdigest()[:16]
        if digest not in images:
            kind = mimetypes.guess_type(path)[0] or 'application/octet-stream'
            if path.lower().endswith('.webp'):
                kind = 'image/webp'
            images[digest] = f'data:{kind};base64,{base64.b64encode(data).decode()}'
        return f'{key}="rgimg:{digest}"'

    return ATTR.sub(attr, html)


def version(repo, ref, name, branch, gh, images):
    """Render one README version. Links use the default branch, where the README lands."""
    source = Source(repo, ref)
    readme, text = source.readme()
    if readme is None:
        return None
    html = render_markdown(gh, text, name)
    sizes = {}
    themes = {theme: localize(theme_html(html, theme), source, readme, name, branch, images, sizes) for theme in THEMES}
    missing = sorted(set(re.findall(r'data-missing="([^"]*)"', themes['light'] + themes['dark'])))
    return {'readme': readme, 'text': text, 'missing': missing, 'warnings': layout_warnings(html, sizes), **themes}


def layout_warnings(html, sizes):
    """Find README layout problems that a program can see."""
    warnings = []
    for tag in IMG.findall(html):
        alt = re.search(r'\balt="([^"]*)"', tag)
        src = re.search(r'\bsrc="([^"]*)"', tag)
        if not (alt and alt[1].strip()):
            warnings.append(f'no alt text: {src[1] if src else tag[:60]}')
    for inner in PICTURE.findall(html):
        if not re.search(r'prefers-color-scheme:\s*dark', inner):
            warnings.append('picture with no dark source')
    warnings += [f'{path} is {size / 1e6:.1f} MB (limit 3 MB)' for path, size in sorted(sizes.items()) if size > 3e6]
    return warnings


def collect(repos, gh):
    images, entries = {}, []
    for path in repos:
        repo = Path(git(path, 'rev-parse', '--show-toplevel').stdout.decode().strip())
        name = github_name(repo)
        head = git(repo, 'rev-parse', '--short', 'HEAD').stdout.decode().strip()
        branch = git(repo, 'rev-parse', '--abbrev-ref', 'HEAD').stdout.decode().strip()
        dirty = bool(git(repo, 'status', '--porcelain').stdout.strip())
        base = default_ref(repo)
        links = base.rsplit('/', 1)[-1] if base else branch
        new = version(repo, None, name, links, gh, images)
        current = version(repo, base, name, links, gh, images) if base else None
        if current and new and current['text'] == new['text'] and current['light'] == new['light']:
            current = None
        entries.append({'name': name, 'path': str(repo), 'branch': branch, 'head': head, 'dirty': dirty,
                        'base': base, 'new': new, 'current': current})
    return entries, images


def page(entries, images):
    styles = {theme: (CSS / f'github-markdown-{theme}.css').read_text() for theme in THEMES}
    data = json.dumps({'repos': entries, 'images': images, 'css': styles}).replace('</', '<\\/')
    stamp = datetime.now().strftime('%Y-%m-%d %H:%M')
    return TEMPLATE.replace('__DATA__', data).replace('__STAMP__', stamp)


def preview(repos, output, gh):
    entries, images = collect(repos, gh)
    output = Path(output).expanduser().resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(page(entries, images))
    return {'output': str(output), 'repos': [
        {'name': item['name'], 'path': item['path'], 'branch': item['branch'], 'head': item['head'],
         'readme': (item['new'] or {}).get('readme'), 'missing': (item['new'] or {}).get('missing', []),
         'warnings': (item['new'] or {}).get('warnings', []),
         'changed': item['current'] is not None}
        for item in entries]}


TEMPLATE = r'''<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>README preview</title>
<style>
*{box-sizing:border-box}
body{margin:0;font:13px/1.4 -apple-system,BlinkMacSystemFont,"Segoe UI","Noto Sans",Helvetica,Arial,sans-serif;background:#f6f8fa;color:#1f2328}
header{position:sticky;top:0;z-index:2;display:flex;flex-wrap:wrap;gap:8px 14px;align-items:center;padding:8px 14px;background:#fff;border-bottom:1px solid #d1d9e0}
header h1{font-size:14px;margin:0 6px 0 0}
select,button{font:inherit;padding:3px 8px;border:1px solid #d1d9e0;border-radius:6px;background:#f6f8fa;color:inherit;cursor:pointer}
.seg{display:inline-flex}.seg button{border-radius:0;margin-left:-1px}.seg button:first-child{border-radius:6px 0 0 6px;margin:0}.seg button:last-child{border-radius:0 6px 6px 0}
.seg button[aria-pressed=true]{background:#1f2328;color:#fff;border-color:#1f2328}
button:disabled{opacity:.4;cursor:default}
.meta{color:#59636e}.meta code{font-size:12px}.warn{color:#d1242f;font-weight:600}
main{display:flex;gap:16px;justify-content:center;align-items:flex-start;padding:16px}
.col{flex:0 1 auto;display:flex;flex-direction:column;gap:6px}
.col>span{font-weight:600;color:#59636e}
iframe{border:0;display:block;border-radius:6px;background:transparent}
.empty{padding:40px;color:#59636e}
</style></head><body>
<header>
<h1>README preview</h1>
<button id="prev" title="Previous (left arrow)">&larr;</button><select id="repo"></select><button id="next" title="Next (right arrow)">&rarr;</button>
<span class="seg" id="theme"><button data-v="light">Light</button><button data-v="dark">Dark</button><button data-v="both">Both</button></span>
<span class="seg" id="ver"><button data-v="new">New</button><button data-v="current">Live on GitHub</button></span>
<span class="seg" id="width"><button data-v="desktop">Desktop</button><button data-v="phone">Phone</button></span>
<span class="meta" id="meta"></span>
</header>
<main id="out"></main>
<script id="data" type="application/json">__DATA__</script>
<script>
const D = JSON.parse(document.getElementById('data').textContent);
const BG = {light: '#ffffff', dark: '#0d1117'}, LINE = {light: '#d1d9e0', dark: '#3d444d'}, MUTED = {light: '#59636e', dark: '#9198a1'};
const WIDTH = {desktop: 924, phone: 390};
const q = new URLSearchParams(location.hash.slice(1));
const s = {repo: q.get('repo') || D.repos[0]?.name, theme: q.get('theme') || 'both', ver: q.get('ver') || 'new', width: q.get('width') || 'desktop'};
const sel = document.getElementById('repo');
for (const r of D.repos) sel.add(new Option(r.name.split('/')[1] + (r.current ? '' : ' (no change)'), r.name));
const img = h => h.replace(/rgimg:([0-9a-f]{16})/g, (_, k) => D.images[k] || '');
function doc(html, theme) {
  const pad = s.width === 'phone' ? 16 : 32;
  return `<!doctype html><html><head><meta charset="utf-8"><style>${D.css[theme]}
html,body{margin:0;background:${BG[theme]};color-scheme:${theme}}
.box{border:1px solid ${LINE[theme]};border-radius:6px;background:${BG[theme]}}
.tab{padding:8px 16px;border-bottom:1px solid ${LINE[theme]};font:600 14px -apple-system,BlinkMacSystemFont,"Segoe UI","Noto Sans",Helvetica,Arial,sans-serif;color:${MUTED[theme]}}
.markdown-body{padding:${pad}px;background:${BG[theme]}}
[data-missing]{outline:2px dashed #d1242f;min-width:40px;min-height:20px}</style></head>
<body><div class="box"><div class="tab">README</div><article class="markdown-body">${img(html)}</article></div>
<script>for (const a of document.links) a.target = '_blank';
const post = () => parent.postMessage({readmeHeight: document.documentElement.scrollHeight}, '*');
new ResizeObserver(post).observe(document.documentElement); addEventListener('load', post); post();<\/script></body></html>`;
}
function frame(html, theme) {
  const f = document.createElement('iframe');
  f.style.width = WIDTH[s.width] + 'px';
  f.style.height = '400px';
  f.srcdoc = doc(html, theme);
  return f;
}
// A sandboxed host (no same origin) blocks contentDocument, so each frame posts its own height.
addEventListener('message', e => {
  const f = [...document.querySelectorAll('iframe')].find(x => x.contentWindow === e.source);
  if (f && e.data?.readmeHeight) f.style.height = e.data.readmeHeight + 'px';
});
function show() {
  const r = D.repos.find(x => x.name === s.repo) || D.repos[0];
  if (!r) { document.getElementById('out').innerHTML = '<p class="empty">No repositories.</p>'; return; }
  s.repo = r.name; sel.value = r.name;
  if (s.ver === 'current' && !r.current) s.ver = 'new';
  for (const [id, key] of [['theme', 'theme'], ['ver', 'ver'], ['width', 'width']])
    for (const b of document.querySelectorAll(`#${id} button`)) b.setAttribute('aria-pressed', b.dataset.v === s[key]);
  document.querySelector('#ver [data-v=current]').disabled = !r.current;
  const v = r[s.ver];
  const meta = [`<code>${r.branch}@${r.head}</code>`, `<code>${r.path}</code>`];
  if (r.dirty) meta.push('<span class="warn">uncommitted changes</span>');
  if (v?.missing?.length) meta.push(`<span class="warn">missing: ${v.missing.join(', ')}</span>`);
  if (v?.warnings?.length) meta.push(`<span class="warn">${v.warnings.join('; ')}</span>`);
  document.getElementById('meta').innerHTML = meta.join(' &middot; ');
  const out = document.getElementById('out');
  out.innerHTML = '';
  if (!v) { out.innerHTML = '<p class="empty">No README.</p>'; return; }
  for (const theme of s.theme === 'both' ? ['light', 'dark'] : [s.theme]) {
    const col = document.createElement('div');
    col.className = 'col';
    if (s.theme === 'both') col.append(Object.assign(document.createElement('span'), {textContent: theme === 'light' ? 'Light' : 'Dark'}));
    col.append(frame(v[theme], theme));
    out.append(col);
  }
  const i = D.repos.indexOf(r);
  document.getElementById('prev').disabled = i === 0;
  document.getElementById('next').disabled = i === D.repos.length - 1;
  history.replaceState(null, '', '#' + new URLSearchParams(s));
}
function step(n) { const i = D.repos.findIndex(x => x.name === s.repo) + n; if (D.repos[i]) { s.repo = D.repos[i].name; show(); scrollTo(0, 0); } }
sel.onchange = () => { s.repo = sel.value; show(); };
document.getElementById('prev').onclick = () => step(-1);
document.getElementById('next').onclick = () => step(1);
for (const [id, key] of [['theme', 'theme'], ['ver', 'ver'], ['width', 'width']])
  document.getElementById(id).onclick = e => { if (e.target.dataset.v) { s[key] = e.target.dataset.v; show(); } };
addEventListener('keydown', e => {
  if (e.target.tagName === 'SELECT') return;
  if (e.key === 'ArrowLeft') step(-1);
  if (e.key === 'ArrowRight') step(1);
  if (e.key === 't') { s.theme = {light: 'dark', dark: 'both', both: 'light'}[s.theme]; show(); }
});
show();
</script></body></html>
'''
