import subprocess
import tempfile
import unittest
from pathlib import Path

import readme_preview as preview

HTML = ('<picture><source media="(prefers-color-scheme: dark)" srcset="docs/a-dark.png">'
        '<img src="docs/a-light.png" alt="A"></picture>'
        '<img src="docs/only.png#gh-dark-mode-only" alt="D">'
        '<a href="LICENSE">MIT</a><a href="#use">Use</a>'
        '<img src="https://camo.githubusercontent.com/x" alt="badge">'
        '<img src="docs/gone.png" alt="gone">')


class ReadmePreviewTest(unittest.TestCase):
    def setUp(self):
        self.repo = Path(tempfile.mkdtemp())
        subprocess.run(['git', 'init', '-q', str(self.repo)], check=True)
        (self.repo / 'docs').mkdir()
        for name in ('a-dark.png', 'a-light.png', 'only.png'):
            (self.repo / 'docs' / name).write_bytes(name.encode())
        self.images = {}
        self.html = {theme: preview.localize(preview.theme_html(HTML, theme), preview.Source(self.repo), 'README.md',
                                             'o/r', 'main', self.images) for theme in preview.THEMES}

    def image(self, html, alt):
        tag = next(tag for tag in preview.IMG.findall(html) if f'alt="{alt}"' in tag)
        key = tag.split('rgimg:')[1][:16]
        return self.images[key]

    def test_each_theme_shows_its_own_picture_source(self):
        for theme, name in (('light', b'a-light.png'), ('dark', b'a-dark.png')):
            html = self.html[theme]
            self.assertNotIn('<source', html)
            self.assertTrue(self.image(html, 'A').endswith(preview.base64.b64encode(name).decode()))

    def test_mode_only_images_follow_the_theme(self):
        self.assertNotIn('alt="D"', self.html['light'])
        self.assertIn('alt="D"', self.html['dark'])

    def test_links_external_images_and_missing_files(self):
        html = self.html['dark']
        self.assertIn('href="https://github.com/o/r/blob/main/LICENSE"', html)
        self.assertIn('href="#use"', html)
        self.assertIn('src="https://camo.githubusercontent.com/x"', html)
        self.assertIn('data-missing="docs/gone.png"', html)
        self.assertEqual(len(self.images), 3)


    def test_layout_warnings(self):
        html = ('<img src="a.png" alt=""><img src="b.png" alt="B">'
                '<picture><img src="c.png" alt="C"></picture>')
        warnings = preview.layout_warnings(html, {'big.webp': 4_000_000, 'small.png': 10})
        self.assertEqual(warnings, ['no alt text: a.png', 'picture with no dark source',
                                    'big.webp is 4.0 MB (limit 3 MB)'])
        self.assertEqual(preview.layout_warnings(HTML.replace('alt="gone"', 'alt="G"'), {}), [])


if __name__ == '__main__':
    unittest.main()
