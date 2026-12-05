import subprocess
import unittest
from unittest.mock import patch

import test_repo_guard as base

guard = base.guard


class ReadmeChecklistTest(unittest.TestCase):
    setUp = base.GuardTest.setUp
    git = base.GuardTest.git
    stage = base.GuardTest.stage

    def test_readme_checklist_section_is_a_finding(self):
        original = guard.run

        def local(args, repo=None, **kwargs):
            if args[:2] == ['git', 'fetch']:
                return subprocess.CompletedProcess(args, 0, b'', b'')
            return original(args, repo, **kwargs)
        surface = {'repository': {'full_name': 'owner/project', 'private': True}, 'resources': {}}
        for text, expected in (('# Tool\n\n## Testing\n\nRun it.\n', True), ('# Tool\n\n## Use\n\nRun it.\n', False)):
            self.stage('README.md', text)
            self.git('commit', '-qm', 'README')
            with self.subTest(text=text), patch.object(guard, 'github_surface', return_value=surface), \
                 patch.object(guard, 'run', side_effect=local):
                rules = {item['rule'] for item in guard.prepare(self.repo)['findings']}
            self.assertEqual('readme-checklist' in rules, expected)


if __name__ == '__main__':
    unittest.main()
