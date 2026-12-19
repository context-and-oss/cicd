"""Positive scanner controls remain data until the smoke stages real inputs."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


class InlineFixtureTests(unittest.TestCase):
    def test_actual_smoke_stages_all_sources_without_changing_bytes(self):
        script = (ROOT / 'scripts/smoke/semgrep-inline.sh').read_text()
        marker = 'python3 - testdata/semgrep-inline-html "$fixtures" <<\'PY\'\n'
        body = script.split(marker, 1)[1].split('\nPY\n', 1)[0]
        source = ROOT / 'testdata/semgrep-inline-html'
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / 'fixtures'
            result = subprocess.run([sys.executable, '-c', body, str(source), str(target)],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            for original in source.rglob('*'):
                if not original.is_file():
                    continue
                relative = original.relative_to(source)
                if relative.name.endswith('.fixture'):
                    relative = relative.with_suffix('')
                self.assertEqual((target / relative).read_bytes(), original.read_bytes(), str(relative))
            for relative in ['unsafe/page.html', 'unsafe/module.htm', 'unsafe/standalone.js',
                             'unsafe/template.html', 'unsafe/.semgrepignore',
                             'unsafe/ignored/excluded.html', 'safe/page.html']:
                self.assertTrue((target / relative).is_file(), relative)
            self.assertFalse(list(target.rglob('*.fixture')))

            # The public composites also run native quality checks. A successful
            # process with zero tests would still leave the smoke in error.
            project = target / 'unsafe'
            self.assertTrue((project / 'go.mod').is_file(), 'missing Go discovery marker')
            tests = subprocess.run(
                ['go', 'test', '-count=1', '-v', './...'], cwd=project,
                env=dict(os.environ, GOWORK='off', GOPROXY='off'),
                capture_output=True, text=True, timeout=120,
            )
            self.assertEqual(tests.returncode, 0, tests.stdout + tests.stderr)
            self.assertIn('--- PASS: TestStagedAssets', tests.stdout)


if __name__ == '__main__':
    unittest.main()
