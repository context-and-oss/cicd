#!/usr/bin/env bash
# The consumer checks can keep this job waiting while main advances. Origin
# carries a credential, so keep remote diagnostics out of the public log.
set -euo pipefail

if ! tip=$(git ls-remote --exit-code origin refs/heads/main 2>/dev/null | cut -f1); then
  echo "::error::Could not confirm the remote tip. Nothing was tagged."
  exit 1
fi
if [[ "$tip" != "$CANDIDATE" || "$(git rev-parse HEAD)" != "$CANDIDATE" ]]; then
  echo "::error::Release candidate has changed since delivery. Nothing was tagged."
  exit 1
fi
git tag "v$VERSION" "$CANDIDATE"
if ! git push origin "refs/tags/v$VERSION" 2>/dev/null; then
  echo "::error::Could not confirm the tag push. Check the remote tag before retrying."
  exit 1
fi
