#!/usr/bin/env bash
set -euo pipefail
asset="dagger_v${VERSION}_linux_amd64.tar.gz"
base="https://dl.dagger.io/dagger/releases/${VERSION}"
tmp="$(mktemp -d)"
curl -fsSL --retry 3 -o "${tmp}/${asset}" "${base}/${asset}"
curl -fsSL --retry 3 -o "${tmp}/checksums.txt" "${base}/checksums.txt"
# Keep only the line naming this asset, so a checksums.txt that lists
# every platform cannot match on a different file, and a checksums.txt
# that omits ours fails here rather than verifying nothing.
grep -E "^[0-9a-f]{64}  ${asset}\$" "${tmp}/checksums.txt" > "${tmp}/expected.sum"
(cd "$tmp" && sha256sum -c expected.sum)
tar -xzf "${tmp}/${asset}" -C "$tmp" dagger
install -m 0755 "${tmp}/dagger" "${DAGGER_INSTALL_DIR:-/usr/local/bin}/dagger"
rm -rf "$tmp"
# Prove the binary that landed is the one that will run, and fail the
# step if it is not — an install that silently produced nothing would
# otherwise surface later as a confusing "dagger: command not found".
installed="$("${DAGGER_INSTALL_DIR:-/usr/local/bin}/dagger" version)"
echo "$installed"
case "$installed" in
  *"v${VERSION} "*) ;;
  *) echo "installed dagger is not v${VERSION}: ${installed}" >&2; exit 1 ;;
esac
# Provision the Dagger engine from ghcr.io/dagger/engine (Dagger's
# official mirror, on GitHub's network) instead of registry.dagger.io,
# whose path from GitHub runners intermittently times out during engine
# provisioning (dagger/dagger #7548/#7593). Identical image + digest.
# Pre-pull with backoff to warm the cache and fail loud if ghcr is
# unreachable; _EXPERIMENTAL_DAGGER_RUNNER_HOST makes the CLI provision
# from the ghcr image directly in the dagger steps that follow.
engine="ghcr.io/dagger/engine:v${VERSION}"
ok=
for delay in 0 5 10 15 20 30 45 60; do
  [ "$delay" = 0 ] || sleep "$delay"
  if docker pull "$engine"; then ok=1; break; fi
  echo "engine image pull failed; retrying"
done
if [ -z "$ok" ]; then
  echo "::error::Failed to pull $engine after 8 attempts"
  exit 1
fi
echo "_EXPERIMENTAL_DAGGER_RUNNER_HOST=docker-image://$engine" >> "$GITHUB_ENV"
