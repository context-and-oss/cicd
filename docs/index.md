# Documentation

cicd runs checks on your source code and the builds you ship. The same
[Dagger](https://dagger.io) functions run locally and in CI. You choose
what to check and what should block a merge. Your team keeps control of
approvals and deployment.

**Start with the [sample walkthrough](tutorials/getting-started.md).**
See why a passing test can still leave a pull request red. If you already
have a project open, [run one check on your code](../README.md#run-your-first-check).

## Getting started

| Your situation | First step | Next step |
|---|---|---|
| We already have CI | [Choose a single module](how-to-guides/use-individual-modules.md) for a missing check | [Compare results](how-to-guides/adopt-incrementally.md) before [replacing an existing step](reference/step-mapping.md) |
| We want standard checks on every pull request | [Run the precommit composite locally](how-to-guides/use-complete-pipeline.md#run-the-complete-pre-commit-pipeline-locally) | Copy the [GitHub Actions](how-to-guides/use-complete-pipeline.md#github-actions) or [Azure DevOps](how-to-guides/use-complete-pipeline.md#azure-devops) starter |
| We want to check what we ship | [Choose a container, archive or source-only run](../README.md#choose-the-commit-pipeline) | [Verify the build before deployment](how-to-guides/build-once.md#deploy-the-exact-assessed-bytes) |
| We need a custom pipeline | [Pick a combination of modules](how-to-guides/mix-and-match-modules.md) | [Connect them in Dagger](how-to-guides/build-your-own-pipeline.md) |

## Working with a real project

- **Setup** · [Source access](../README.md#availability-and-source-access) · [Release notes](https://github.com/context-and-oss/cicd/releases) · [Upgrade notes](../CHANGELOG.md) · [Local pre-push hook](how-to-guides/run-pipeline-locally.md)
- **Project layout** · [No Dockerfile](how-to-guides/use-without-dockerfile.md) · [Custom tests](how-to-guides/use-without-dockerfile.md#witnessed-tests-and-coverage-quality-test) · [Monorepo](reference/commit-monorepo.md)
- **Reading results** · [Understand a verdict](tutorials/getting-started.md#read-a-verdict) · [Confirm tests ran](how-to-guides/use-individual-modules.md#quality) · [Findings by concern](reference/findings-by-concern.md)
- **Beyond the source checks** · [Module directory](../README.md#module-reference) · [Running-app checks](reference/dast.md) · [Delivery model](explanation/continuous-delivery/cd-model/overview.md)

## Browse by section

[Walkthroughs](tutorials/index.md) · [How-to guides](how-to-guides/index.md) ·
[Reference](reference/index.md) · [Explanation](explanation/index.md)

The [engineering doctrine](./explanation/doctrine.md) is the one page to read
before changing a scanner, linter or gate, and the [glossary](./explanation/glossary.md)
defines the words the rest of the documentation uses with a fixed meaning.

Every diagram under `docs/assets/` is a `.drawio.png`: the PNG carries its own
draw.io source, so open the file in [draw.io](https://www.drawio.com/) to edit
it and export it back over itself with the diagram embedded. A re-export that
drops the source leaves an image nobody can change.
