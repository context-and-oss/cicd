#!/usr/bin/env bash
# GitHub-hosted Ubuntu only. Run before the Dagger engine starts: pruning a
# live engine can remove snapshots the audit still needs.
set -euo pipefail
if [[ ${GITHUB_ACTIONS:-} != true || ${RUNNER_ENVIRONMENT:-} != github-hosted || ${RUNNER_OS:-} != Linux ]]; then
  echo "Storage cleanup is only for GitHub-hosted Linux runners." >&2
  exit 1
fi

before=$(df --output=avail -B1 / | tail -n 1 | tr -d ' ')
echo "Runner disk before cleanup:"
df -h /
for path in \
  /usr/local/lib/android \
  /usr/share/dotnet \
  /opt/ghc \
  /usr/local/.ghcup \
  /usr/share/swift; do
  if [ -e "$path" ]; then
    echo "Removing unused host toolchain: $path"
    sudo rm -rf -- "$path"
  fi
done
docker image prune --all --force
after=$(df --output=avail -B1 / | tail -n 1 | tr -d ' ')
echo "Runner disk after cleanup:"
df -h /
echo "Reclaimed $(( (after - before) / 1024 / 1024 / 1024 )) GiB for Dagger"
