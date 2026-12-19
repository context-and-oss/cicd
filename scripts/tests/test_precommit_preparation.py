"""Execute the option assembly shipped to GitHub and both Azure starters."""
from pathlib import Path
import subprocess
import unittest

import yaml


ROOT = Path(__file__).resolve().parents[2]
STARTERS = (
    ".github/workflows/precommit.yml",
    "templates/azure-devops/precommit.yml",
    "templates/azure-devops/shared/precommit.yml",
)
OPTIONS = ("TOOLCHAIN_IMAGE", "PREPARE_CMD", "PREPARE_LANGUAGE",
           "PREPARE_TEST_LABEL", "TEST_CMD", "TEST_LEGS", "COVERAGE_PATH")


def flag(key):
    return key.lower().replace("_", "-")


def assemble(path, values):
    doc = yaml.load((ROOT / path).read_text(), Loader=yaml.BaseLoader)
    if "jobs" in doc:
        steps = doc["jobs"]["precommit"]["steps"]
        step = next(s for s in steps if s.get("name") == "Run precommit composite")
        body = step["run"]
        end = "# Licence policy."
    else:
        step = next(s for s in doc["steps"] if s.get("displayName") == "Run precommit composite")
        body = step["bash"]
        end = 'case "${NPM_FEED_URL:-}"'
    start = body.index("extra=(")
    fragment = body[start:body.index(end, start)]
    result = subprocess.run(
        ["bash", "-ec", fragment + r'''printf '%s\0' "${extra[@]}"'''],
        env={"PARALLELISM": "1", "NODE_PROJECT_LIMIT": "4", **values},
        check=True, stdout=subprocess.PIPE,
    )
    return step["env"], result.stdout.decode().split("\0")[:-1]


class PrecommitPreparation(unittest.TestCase):
    def test_starters_preserve_exact_arguments(self):
        prep = dict(TOOLCHAIN_IMAGE="sdk:10", PREPARE_LANGUAGE="dotnet",
                    PREPARE_CMD='echo "$PROJECT" && dotnet build "My App"')
        for path in STARTERS:
            for values in (
                {},
                dict(prep, TEST_CMD="dotnet test --no-build", COVERAGE_PATH="out/coverage.xml"),
                dict(prep, PREPARE_TEST_LABEL="api",
                     TEST_LEGS='[{"label":"api","language":"dotnet","cmd":"dotnet test --no-build"}]'),
            ):
                with self.subTest(path=path, inputs=list(values)):
                    bindings, args = assemble(path, values)
                    for key in OPTIONS:
                        binding = ("${{ inputs." + flag(key) + " }}" if path.startswith(".github")
                                   else "$(" + key + ")")
                        self.assertEqual(bindings[key], binding)
                    expected = {"--parallelism": "1", "--node-project-limit": "4"}
                    expected.update({"--" + flag(k): v for k, v in values.items()})
                    self.assertEqual(len(args), 2 * len(expected))
                    self.assertEqual(dict(zip(args[::2], args[1::2])), expected)
